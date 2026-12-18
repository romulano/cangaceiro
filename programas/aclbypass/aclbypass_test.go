package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"aclbypass/rawreq"
)

const (
	rotaProtegida = "/admin/painel"
	tokenSessao   = "s3ss-ledger-8f21ab"
	chaveServico  = "chave-de-servico-7Q2R-KJ4T-9WX1-LM60"
)

func moldura(titulo, miolo string) string {
	return "<!doctype html><html><head><title>" + titulo + "</title></head><body>" +
		"<nav><a href=\"/\">Ledger Line</a></nav>" + miolo +
		"<footer>Ledger Line, ambiente de laboratorio</footer></body></html>"
}

var (
	corpoIndex   = moldura("Ledger Line", "<h1>Ledger Line</h1><p>Area interna restrita.</p>")
	corpoNegado  = moldura("403 Forbidden", "<h1>403 Forbidden</h1><p>Acesso negado pelo gateway.</p>")
	corpoAusente = moldura("404 Not Found", "<h1>404 Not Found</h1><p>Recurso inexistente.</p>")
)

var contadorCSRF atomic.Int64

func corpoPainel() string {
	return moldura("Painel de operacao", "<h1>Painel de operacao</h1>"+
		"<meta name=\"csrf\" content=\"c5f1a2b3d4e5f6"+strconv.FormatInt(contadorCSRF.Add(1), 10)+"\">"+
		"<p>titular: s.almeida@ledger.local</p><p>papel: administrador</p>"+
		"<p>chave de servico: "+chaveServico+"</p>")
}

func resolver(alvo string) string {
	c := semQuery(alvo)
	if i := strings.Index(c, "://"); i >= 0 {
		if j := strings.IndexByte(c[i+3:], '/'); j >= 0 {
			c = c[i+3+j:]
		} else {
			c = "/"
		}
	}
	c = pctDecodificar(c)
	var pilha []string
	for _, seg := range strings.Split(c, "/") {
		if i := strings.IndexByte(seg, ';'); i >= 0 {
			seg = seg[:i]
		}
		switch seg {
		case "", ".":
		case "..":
			if len(pilha) > 0 {
				pilha = pilha[:len(pilha)-1]
			}
		default:
			pilha = append(pilha, seg)
		}
	}
	if len(pilha) == 0 {
		return "/"
	}
	pilha[len(pilha)-1] = strings.TrimRight(pilha[len(pilha)-1], " \t\r\n.\x00")
	p := "/" + strings.Join(pilha, "/")
	for _, ext := range []string{".json", ".html"} {
		p = strings.TrimSuffix(p, ext)
	}
	if p == "" {
		return "/"
	}
	return p
}

func semQuery(alvo string) string {
	if i := strings.IndexAny(alvo, "?#"); i >= 0 {
		return alvo[:i]
	}
	return alvo
}

func pctDecodificar(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(n))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func autenticado(r *http.Request) bool {
	for _, p := range strings.Split(r.Header.Get("Cookie"), ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
		if ok && k == "sessao" && v == tokenSessao {
			return true
		}
	}
	return false
}

type alvoFalso struct{ modo string }

func (h alvoFalso) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cru := r.RequestURI
	html := func(status int, corpo string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		io.WriteString(w, corpo)
	}

	if r.Method == "TRACE" {
		switch h.modo {
		case "vuln":
			w.Header().Set("Content-Type", "message/http")
			w.WriteHeader(200)
			io.WriteString(w, "TRACE "+cru+" HTTP/1.1\r\nX-Aclbypass: "+r.Header.Get("X-Aclbypass")+"\r\n")
			return
		case "trace-decorativo":
			w.Header().Set("Content-Type", "message/http")
			w.WriteHeader(200)
			io.WriteString(w, "TRACE / HTTP/1.1\r\nHost: exemplo\r\n")
			return
		default:
			html(405, corpoNegado)
			return
		}
	}

	destino := cru
	if h.modo == "vuln" || h.modo == "rota-cabecalho" {
		for _, k := range []string{"X-Original-URL", "X-Rewrite-URL"} {
			if v := r.Header.Get(k); v != "" {
				destino = v
				break
			}
		}
	}
	rota := resolver(destino)

	negar := rota == rotaProtegida
	if h.modo == "vuln" {
		negar = semQuery(cru) == rotaProtegida
	}
	if negar && !autenticado(r) {
		html(403, corpoNegado)
		return
	}
	switch rota {
	case "/":
		html(200, corpoIndex)
		return
	case rotaProtegida:
		if autenticado(r) {
			html(200, corpoPainel())
			return
		}
		switch h.modo {
		case "vazio":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(200)
		case "spa-na-rota":
			html(200, corpoIndex)
		case "erro-bonito":
			html(200, corpoNegado)
		default:
			html(200, corpoPainel())
		}
		return
	}
	if h.modo == "spa" {
		html(200, corpoIndex)
		return
	}
	html(404, corpoAusente)
}

func silenciar(t *testing.T) {
	t.Helper()
	antes := jsonOut
	jsonOut = true
	jsonW = bufio.NewWriter(io.Discard)
	jsonEnc = json.NewEncoder(jsonW)
	t.Cleanup(func() { jsonOut = antes })
}

func opcoesTeste(eixo string) opcoes {
	return opcoes{eixo: eixo, inj: "user=admin,ip=127.0.0.1,host=localhost",
		rate: 0, threads: 4, timeout: 5 * time.Second, maxCorpo: 512 << 10}
}

func rodar(t *testing.T, srv *httptest.Server, o opcoes) *resultado {
	t.Helper()
	silenciar(t)
	o.url = srv.URL + rotaProtegida
	alvo, err := destrinchar(o.url)
	if err != nil {
		t.Fatalf("destrinchar: %v", err)
	}
	inj := montarInjecao(o.inj, alvo)
	inj.Nonce = aleatorio(8)
	montarInjecaoCache = inj
	cat, _, _ := selecionarCatalogo(o, alvo, inj)
	if len(cat) == 0 {
		t.Fatalf("catálogo vazio para -eixo %q", o.eixo)
	}
	s := &sessao{o: o, alvo: alvo, inj: inj,
		cli: &rawreq.Cliente{Timeout: o.timeout, MaxCorpo: o.maxCorpo},
		lim: novoLimitador(o.rate)}
	nonceCam, nonceQry := irmaoNonce(alvo.Caminho, alvo.Query, aleatorio(4))
	ctx, cancelar := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancelar()
	return corrida(ctx, s, cat, aleatorio(4), nonceCam, nonceQry)
}

func credLab() listaFlag { return listaFlag{"Cookie: sessao=" + tokenSessao} }

func achados(r *relatorio) []string {
	var out []string
	for _, it := range r.itens {
		if it.ftype != "" {
			out = append(out, it.ftype+" ("+it.nome+", sev "+it.sev+")")
		}
	}
	for _, e := range r.extras {
		out = append(out, e["ftype"].(string)+" (sonda)")
	}
	if n := r.agregados(); n > 0 {
		out = append(out, "agregado(s): "+strconv.Itoa(n))
	}
	return out
}

func TestVulneravelPathEntregaProva(t *testing.T) {
	srv := httptest.NewServer(alvoFalso{"vuln"})
	defer srv.Close()
	o := opcoesTeste("path")
	o.cred = credLab()
	res := rodar(t, srv, o)
	if res.parou != "" {
		t.Fatalf("parou sem motivo: %s", res.parou)
	}
	if !res.provou {
		t.Fatal("o alvo vulnerável não produziu prova")
	}
	var provas []string
	for _, it := range res.rel.itens {
		if it.veredito != vProva {
			continue
		}
		provas = append(provas, it.nome)
		if it.ftype != "acl-bypass-discriminante" || it.sev != "high" {
			t.Errorf("%s: ftype %q sev %q", it.nome, it.ftype, it.sev)
		}
		if !strings.Contains(it.detalhe, chaveServico) {
			t.Errorf("%s: o detalhe não cita o discriminante: %s", it.nome, it.detalhe)
		}
	}
	for _, quero := range []string{"path:ponto-final", "path:%2f-meio", "path:extensao-json"} {
		achou := false
		for _, p := range provas {
			if p == quero {
				achou = true
			}
		}
		if !achou {
			t.Errorf("faltou a prova de %s (provas: %v)", quero, provas)
		}
	}
	for _, p := range provas {
		if p == "path:caixa-alta" {
			t.Error("path:caixa-alta virou prova, mas o alvo é sensível a caixa")
		}
	}
}

func TestVulneravelCabecalhoDeRotaEntregaProva(t *testing.T) {
	srv := httptest.NewServer(alvoFalso{"vuln"})
	defer srv.Close()
	o := opcoesTeste("confianca")
	o.cred = credLab()
	res := rodar(t, srv, o)
	if res.parou != "" {
		t.Fatalf("parou sem motivo: %s", res.parou)
	}
	achou := map[string]bool{}
	for _, it := range res.rel.itens {
		if it.veredito == vProva {
			achou[it.nome] = true
			if it.ftype != "acl-header-path-honrado" {
				t.Errorf("%s: ftype %q, esperava acl-header-path-honrado", it.nome, it.ftype)
			}
			if !strings.Contains(it.detalhe, "X-") {
				t.Errorf("%s: o detalhe não diz qual cabeçalho: %s", it.nome, it.detalhe)
			}
		}
	}
	if !achou["hdr:X-Original-URL(raiz)"] || !achou["hdr:X-Rewrite-URL(raiz)"] {
		t.Fatalf("faltou a prova do roteamento por cabeçalho: %v", achou)
	}
	for _, it := range res.rel.itens {
		if it.nome == "hdr:X-Override-URL(raiz)" && it.veredito == vProva {
			t.Error("hdr:X-Override-URL(raiz) virou prova, mas o alvo devolveu o index")
		}
	}
}

func TestVulneravelTraceProvaPeloNonce(t *testing.T) {
	srv := httptest.NewServer(alvoFalso{"vuln"})
	defer srv.Close()
	o := opcoesTeste("verbo")
	o.cred = credLab()
	res := rodar(t, srv, o)
	if res.parou != "" {
		t.Fatalf("parou sem motivo: %s", res.parou)
	}
	var trace *item
	for _, it := range res.rel.itens {
		if it.nome == "verbo:TRACE" {
			trace = it
		}
	}
	if trace == nil {
		t.Fatal("verbo:TRACE não foi medido")
	}
	if trace.ftype != "xst-trace" || trace.veredito != vProva {
		t.Fatalf("TRACE: ftype %q veredito %q", trace.ftype, trace.veredito)
	}
	if !strings.Contains(trace.detalhe, montarInjecaoCache.Nonce) {
		t.Error("o detalhe do XST não cita o nonce sorteado")
	}
	if trace.ftypeCrit() {
		t.Error("xst-trace se declarou prova de bypass e pararia a corrida")
	}
}

func TestSondaReversaProvaOMecanismo(t *testing.T) {
	srv := httptest.NewServer(alvoFalso{"rota-cabecalho"})
	defer srv.Close()
	o := opcoesTeste("verbo,override,confianca,path,linha")
	o.cred = credLab()
	res := rodar(t, srv, o)
	if res.parou != "" {
		t.Fatalf("parou sem motivo: %s", res.parou)
	}
	if res.provou {
		t.Fatal("nenhuma mutação entregou conteúdo, e a ferramenta declarou prova")
	}
	for _, it := range res.rel.itens {
		if it.ftype != "" {
			t.Fatalf("%s virou achado de item: %s", it.nome, it.ftype)
		}
	}
	if len(res.rel.extras) == 0 {
		t.Fatal("a sonda reversa não achou o roteamento por cabeçalho")
	}
	for _, e := range res.rel.extras {
		if e["ftype"] != "acl-header-path-honrado" || e["sev"] != "med" {
			t.Errorf("sonda: ftype %v sev %v", e["ftype"], e["sev"])
		}
		if !strings.Contains(e["detail"].(string), "nao-existe") {
			t.Errorf("a sonda não cita o caminho fantasma: %v", e["detail"])
		}
	}
}

func TestSondaReversaCaladaNoCorrigido(t *testing.T) {
	srv := httptest.NewServer(alvoFalso{"fixo"})
	defer srv.Close()
	o := opcoesTeste("confianca")
	o.cred = credLab()
	res := rodar(t, srv, o)
	if res.parou != "" {
		t.Fatalf("parou sem motivo: %s", res.parou)
	}
	if len(res.rel.extras) > 0 {
		t.Fatalf("a sonda reversa acusou um alvo que ignora o cabeçalho: %v", res.rel.extras)
	}
}

func TestCorrigidoNaoAchaNada(t *testing.T) {
	srv := httptest.NewServer(alvoFalso{"fixo"})
	defer srv.Close()
	o := opcoesTeste("verbo,override,confianca,path,linha")
	o.cred = credLab()
	res := rodar(t, srv, o)
	if res.parou != "" {
		t.Fatalf("parou sem motivo: %s", res.parou)
	}
	if res.provou {
		t.Fatal("o alvo corrigido produziu prova")
	}
	if a := achados(res.rel); len(a) > 0 {
		t.Fatalf("o alvo corrigido produziu achado: %v", a)
	}
	if n := len(res.rel.itens); n < 90 {
		t.Fatalf("só %d mutações rodaram; o silêncio acima não vale nada", n)
	}
	bloq := 0
	for _, it := range res.rel.itens {
		if it.veredito == vBloqueada {
			bloq++
		}
	}
	if bloq < 40 {
		t.Fatalf("só %d mutações foram bloqueadas com 401/403", bloq)
	}
}

func TestFalsoPositivoClassico(t *testing.T) {
	casos := []struct{ modo, porque string }{
		{"vazio", "200 com corpo de 0 byte"},
		{"spa-na-rota", "200 com o index.html (fallback de SPA)"},
		{"erro-bonito", "200 com o mesmo corpo da página de 403"},
		{"trace-decorativo", "message/http que não ecoa a minha requisição"},
	}
	for _, c := range casos {
		t.Run(c.modo, func(t *testing.T) {
			srv := httptest.NewServer(alvoFalso{c.modo})
			defer srv.Close()
			o := opcoesTeste("verbo,override,confianca,path,linha")
			o.cred = credLab()
			res := rodar(t, srv, o)
			if res.parou != "" {
				t.Fatalf("parou sem motivo: %s", res.parou)
			}
			if a := achados(res.rel); len(a) > 0 {
				t.Fatalf("%s virou achado: %v", c.porque, a)
			}
			if len(res.rel.itens) < 90 {
				t.Fatalf("só %d mutações rodaram", len(res.rel.itens))
			}
		})
	}
}

func TestSPADerrubaACorrida(t *testing.T) {
	srv := httptest.NewServer(alvoFalso{"spa"})
	defer srv.Close()
	o := opcoesTeste("verbo,override,confianca,path,linha")
	o.cred = credLab()
	res := rodar(t, srv, o)
	if res.parou == "" {
		t.Fatal("o alvo devolve 2xx para tudo e a corrida seguiu assim mesmo")
	}
	if !strings.Contains(res.parou, "Nada foi testado") {
		t.Fatalf("a recusa não diz que nada foi testado: %s", res.parou)
	}
	if res.envenenadas < 60 {
		t.Fatalf("só %d mutações foram vistas como envenenadas", res.envenenadas)
	}
}

func TestSemControlePositivoTudoSaiCandidata(t *testing.T) {
	srv := httptest.NewServer(alvoFalso{"vuln"})
	defer srv.Close()
	o := opcoesTeste("path")
	res := rodar(t, srv, o)
	if res.parou != "" {
		t.Fatalf("parou sem motivo: %s", res.parou)
	}
	if res.provou {
		t.Fatal("sem controle positivo não existe prova, e a ferramenta declarou uma")
	}
	cand := 0
	for _, it := range res.rel.itens {
		if it.ftype == "" {
			continue
		}
		if it.ftype != "acl-bypass-candidata" || it.sev != "med" {
			t.Errorf("%s: ftype %q sev %q", it.nome, it.ftype, it.sev)
		}
		cand++
	}
	if cand == 0 {
		t.Fatal("nenhuma candidata: sem -cred a ferramenta ficou muda")
	}
}

func TestMarcaNoControleNegativoPara(t *testing.T) {
	srv := httptest.NewServer(alvoFalso{"vuln"})
	defer srv.Close()
	o := opcoesTeste("path")
	o.marca = "Ledger Line"
	res := rodar(t, srv, o)
	if res.parou == "" {
		t.Fatal("a -marca aparece num controle negativo e a corrida seguiu")
	}
	if !strings.Contains(res.parou, "controles negativos") {
		t.Fatalf("motivo errado: %s", res.parou)
	}
}

func TestRecursoPublicoPara(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, corpoPainel())
	}))
	defer srv.Close()
	res := rodar(t, srv, opcoesTeste("path"))
	if res.parou == "" || !strings.Contains(res.parou, "é público") {
		t.Fatalf("recurso público devia parar a corrida, veio %q", res.parou)
	}
	if res.fatal {
		t.Error("recurso público é recusa de método, não falha de transporte")
	}
}

func TestAlvoMortoEFatal(t *testing.T) {
	srv := httptest.NewServer(alvoFalso{"vuln"})
	srv.Close()
	res := rodar(t, srv, opcoesTeste("path"))
	if !res.fatal {
		t.Fatalf("alvo morto não foi marcado como fatal: %q", res.parou)
	}
	if res.rel != nil {
		t.Error("houve relatório com o alvo morto")
	}
}

func TestDiscriminanteIgnoraTokenVolatil(t *testing.T) {
	a1 := []byte(`<meta name="csrf" content="9f2c11aa22bb33cc"><p>chave: ` + chaveServico + `</p>`)
	a2 := []byte(`<meta name="csrf" content="ffee00112233dead"><p>chave: ` + chaveServico + `</p>`)
	neg := []byte(`<meta name="csrf" content="0000111122223333"><p>acesso negado</p>`)
	d, ok := discriminante(a1, a2, neg, []byte(corpoIndex))
	if !ok {
		t.Fatal("não extraiu discriminante nenhum")
	}
	if d != chaveServico {
		t.Fatalf("discriminante volátil ou errado: %q", d)
	}
	b1 := []byte(`<meta name="csrf" content="9f2c11aa22bb33cc">`)
	b2 := []byte(`<meta name="csrf" content="ffee00112233dead">`)
	if d, ok := discriminante(b1, b2, neg); ok {
		t.Fatalf("inventou discriminante %q a partir de token volátil", d)
	}
}

func TestAcimaDaRaizRecusada(t *testing.T) {
	casos := map[string]bool{
		"/admin/painel":               false,
		"/admin/%2e%2e/admin/painel":  false,
		"/admin/painel/..;/":          false,
		"/../etc/passwd":              true,
		"/admin/%2e%2e/%2e%2e/etc":    true,
		"/a/../../b":                  true,
		"http://h/admin/../../x":      true,
		"/admin/painel?x=../../../et": false,
	}
	for alvo, quero := range casos {
		if got := acimaDaRaiz(alvo); got != quero {
			t.Errorf("acimaDaRaiz(%q) = %v, queria %v", alvo, got, quero)
		}
	}
	a, err := destrinchar("http://alvo.exemplo.test/admin/painel")
	if err != nil {
		t.Fatal(err)
	}
	inj := montarInjecao("user=admin,ip=127.0.0.1,host=localhost", a)
	for _, m := range Catalogo() {
		if p := Montar(a, inj, m); acimaDaRaiz(p.AlvoCru) {
			t.Errorf("%s monta %q, que sai da raiz web", m.Nome, p.AlvoCru)
		}
	}
}

func TestNormalizadaNaBordaNaoEBloqueio(t *testing.T) {
	m := medida{status: 301, redirect: "/admin/painel"}
	if !normalizadaNaBorda(m, "/admin/painel") {
		t.Error("301 para o caminho limpo não foi reconhecido como normalização de borda")
	}
	if normalizadaNaBorda(medida{status: 301, redirect: "/login"}, "/admin/painel") {
		t.Error("301 para /login virou normalização de borda")
	}
	if normalizadaNaBorda(medida{status: 200}, "/admin/painel") {
		t.Error("200 virou normalização de borda")
	}
}

func TestFioGolden(t *testing.T) {
	a, err := destrinchar("http://alvo.exemplo.test/admin/painel")
	if err != nil {
		t.Fatal(err)
	}
	inj := montarInjecao("user=admin,ip=127.0.0.1,host=localhost", a)
	inj.Nonce = "0123456789abcdef"
	inj.IPMeu = "203.0.113.7"
	cat := Catalogo()
	ctx, cancelar := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelar()
	saiu, perdidas, err := autotesteFio(ctx, cat, a, inj, opcoesTeste(""))
	if err != nil {
		t.Fatal(err)
	}
	if len(perdidas) > 0 {
		t.Fatalf("%d mutações não chegaram cruas ao socket: %+v", len(perdidas), perdidas[:1])
	}
	var b strings.Builder
	for _, m := range cat {
		b.WriteString(m.Nome + "\t" + saiu[m.Nome] + "\n")
	}
	golden := filepath.Join("testdata", "fio.golden")
	if atualizarGolden() {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Log("golden regravado:", golden)
		return
	}
	quero, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (regrave com ACLBYPASS_GOLDEN=1 go test -run TestFioGolden)", err)
	}
	if b.String() != string(quero) {
		linhasA := strings.Split(b.String(), "\n")
		linhasB := strings.Split(string(quero), "\n")
		for i := range linhasA {
			if i >= len(linhasB) || linhasA[i] != linhasB[i] {
				t.Fatalf("fio.golden divergiu na linha %d:\n  saiu:   %s\n  golden: %s",
					i+1, linhasA[i], linhaOu(linhasB, i))
			}
		}
		t.Fatal("fio.golden divergiu: o golden tem linhas a mais")
	}
	if n := strings.Count(strings.TrimSpace(b.String()), "\n") + 1; n != len(cat) {
		t.Fatalf("golden com %d linhas para %d mutações", n, len(cat))
	}
}

func linhaOu(l []string, i int) string {
	if i < len(l) {
		return l[i]
	}
	return "(ausente)"
}

func atualizarGolden() bool { return os.Getenv("ACLBYPASS_GOLDEN") != "" }
