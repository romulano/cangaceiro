package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type modoBorda int

const (
	bordaVuln modoBorda = iota
	bordaChaveada
	bordaVary
	bordaSemCache
)

const hostFixo = "loja.exemplo.test"

type entradaFake struct {
	corpo  []byte
	nasceu time.Time
}

type bordaFake struct {
	mu      sync.Mutex
	cache   map[string]entradaFake
	modo    modoBorda
	origens int
	hits    int
}

func novaBorda(t *testing.T, modo modoBorda) (*bordaFake, *httptest.Server) {
	t.Helper()
	b := &bordaFake{cache: map[string]entradaFake{}, modo: modo}
	s := httptest.NewServer(b)
	t.Cleanup(s.Close)
	return b, s
}

func (b *bordaFake) origem(r *http.Request) []byte {
	host := r.Header.Get("X-Forwarded-Host")
	if host == "" {
		if b.modo == bordaVuln || b.modo == bordaSemCache {
			host = r.Host
		} else {
			host = hostFixo
		}
	}
	return []byte("<!doctype html><html><head><title>Loja Falsa</title></head><body>\n" +
		"<h1>Loja Falsa</h1>\n<p>host: " + host + "</p>\n</body></html>\n")
}

func (b *bordaFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if b.modo == bordaSemCache {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		b.mu.Lock()
		b.origens++
		b.mu.Unlock()
		w.Write(append(b.origem(r), []byte("<!-- "+hexAleatorioTeste()+" -->\n")...))
		return
	}
	chave := r.Method + " " + r.URL.RequestURI()
	if b.modo == bordaChaveada || b.modo == bordaVary {
		chave += " | xfh=" + r.Header.Get("X-Forwarded-Host")
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=60")
	if b.modo == bordaVary {
		w.Header().Set("Vary", "X-Forwarded-Host")
	}
	b.mu.Lock()
	e, ok := b.cache[chave]
	if !ok {
		e = entradaFake{corpo: b.origem(r), nasceu: time.Now()}
		b.cache[chave] = e
		b.origens++
		b.mu.Unlock()
		w.Header().Set("X-Cache", "MISS")
		w.Header().Set("Age", "0")
		w.Write(e.corpo)
		return
	}
	b.hits++
	b.mu.Unlock()
	w.Header().Set("X-Cache", "HIT")
	w.Header().Set("Age", fmt.Sprint(int(time.Since(e.nasceu).Seconds())))
	w.Write(e.corpo)
}

func hexAleatorioTeste() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}

const catalogoTeste = "X-Forwarded-Host\nX-Real-IP\nX-Debug\nX-Locale\nX-Theme\nX-Request-Id\n"

func arquivoHdrs(t *testing.T, conteudo string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "hdrs.txt")
	if err := os.WriteFile(p, []byte(conteudo), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func rodarContra(t *testing.T, alvo string, ajustar func(*opcoes)) *app {
	t.Helper()
	o := &opcoes{
		url: alvo, modo: "auto", buster: "auto", reads: 2, c: 2,
		rate: rateTeto, timeout: 5 * time.Second, inseguro: true,
		maxBody: 512 * 1024, ua: "cachepoison-test", hdrs: arquivoHdrs(t, catalogoTeste),
		wait: time.Second, oobLog: t.TempDir(),
	}
	if ajustar != nil {
		ajustar(o)
	}
	a := &app{o: o, inicio: time.Now(), ipsVistos: map[string]bool{}}
	a.cli = novoCliente(o.rate, o.timeout, o.inseguro, o.maxBody, o.ua)
	u, err := url.Parse(o.url)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancelar := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancelar()
	a.ips = resolver(ctx, u.Host)
	a.cob.IPsResolvidos = len(a.ips)
	a.rodar(ctx)
	return a
}

func graves(a *app) []achado {
	var out []achado
	for _, f := range a.achados {
		if f.Sev != "info" {
			out = append(out, f)
		}
	}
	return out
}

func acharFtype(a *app, ft string) *achado {
	for i := range a.achados {
		if a.achados[i].Ftype == ft {
			return &a.achados[i]
		}
	}
	return nil
}

func descrever(a *app) string {
	var b strings.Builder
	for _, f := range a.achados {
		fmt.Fprintf(&b, "\n  [%s] %s (%s)", f.Sev, f.Titulo, f.Ftype)
	}
	if b.Len() == 0 {
		return " (nenhum achado)"
	}
	return b.String()
}

func TestVulneravelEnvenenaEAcha(t *testing.T) {
	b, s := novaBorda(t, bordaVuln)
	a := rodarContra(t, s.URL+"/", nil)

	f := acharFtype(a, "cache-envenenado")
	if f == nil {
		t.Fatalf("a borda vulnerável não foi denunciada:%s", descrever(a))
	}
	if f.Sev != "high" {
		t.Fatalf("severidade %q, esperava high", f.Sev)
	}
	if !strings.Contains(f.Titulo, "X-Forwarded-Host") && !strings.Contains(f.Detalhe, "X-Forwarded-Host") {
		t.Fatalf("o achado não nomeia o cabeçalho: %q / %q", f.Titulo, f.Detalhe)
	}
	if !strings.Contains(f.Detalhe, "X-Cache: HIT") {
		t.Fatalf("o achado não carrega o estado de cache da leitura limpa: %q", f.Detalhe)
	}
	if !strings.Contains(f.Detalhe, "Age") {
		t.Fatalf("o achado não carrega o Age da leitura limpa: %q", f.Detalhe)
	}
	if !strings.Contains(f.Alvo, "hcp=") {
		t.Fatalf("o alvo do achado não leva cache-buster: %q", f.Alvo)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.hits == 0 {
		t.Fatal("nenhum HIT aconteceu na borda falsa: o teste não mediu cache nenhum")
	}
}

func TestVulneravelPegaPortaDoHost(t *testing.T) {
	_, s := novaBorda(t, bordaVuln)
	a := rodarContra(t, s.URL+"/", func(o *opcoes) { o.modo = "cloak" })
	achou := false
	for _, f := range a.achados {
		if f.Ftype == "cache-envenenado" && strings.Contains(f.Titulo, "porta") {
			achou = true
		}
	}
	if !achou {
		t.Fatalf("a porta do Host não foi denunciada:%s", descrever(a))
	}
}

func TestCorrigidoChaveiaOCabecalhoENaoAcha(t *testing.T) {
	b, s := novaBorda(t, bordaChaveada)
	a := rodarContra(t, s.URL+"/", nil)

	if g := graves(a); len(g) > 0 {
		t.Fatalf("FALSO POSITIVO contra a borda corrigida:%s", descrever(a))
	}
	f := acharFtype(a, "host-header-refletido")
	if f == nil {
		t.Fatalf("a fase cara não chegou a rodar — o teste seria vazio:%s", descrever(a))
	}
	if !strings.Contains(f.Detalhe, "NÃO É ACHADO") {
		t.Fatalf("o texto do info não diz que reflexão não é achado: %q", f.Detalhe)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.hits == 0 {
		t.Fatal("a borda corrigida não deu HIT nenhum: o controle 1 teria parado e o teste seria vazio")
	}
}

func TestCorrigidoComVaryDeclaradoNaoAcha(t *testing.T) {
	_, s := novaBorda(t, bordaVary)
	a := rodarContra(t, s.URL+"/", nil)
	if g := graves(a); len(g) > 0 {
		t.Fatalf("FALSO POSITIVO com Vary declarado:%s", descrever(a))
	}
	if f := acharFtype(a, "cache-entrada-chaveada"); f == nil {
		t.Fatalf("não reconheceu o Vary como entrada chaveada:%s", descrever(a))
	}
}

func TestSemCacheSuspendeComMotivo(t *testing.T) {
	_, s := novaBorda(t, bordaSemCache)
	a := rodarContra(t, s.URL+"/", nil)
	if g := graves(a); len(g) > 0 {
		t.Fatalf("achado contra alvo sem cache:%s", descrever(a))
	}
	f := acharFtype(a, "cache-ausente")
	if f == nil {
		t.Fatalf("não registrou a ausência de cache:%s", descrever(a))
	}
	if a.cob.MotivoParada == "" {
		t.Fatal("parou sem escrever o motivo da parada")
	}
	if a.cob.HdrsTestados != 0 {
		t.Fatalf("varreu %d cabeçalhos mesmo sem controle 1", a.cob.HdrsTestados)
	}
	if !strings.Contains(f.Detalhe, "SUSPENSA") {
		t.Fatalf("o texto não deixa claro que a varredura foi suspensa: %q", f.Detalhe)
	}
}

func TestContratoNDJSON(t *testing.T) {
	_, s := novaBorda(t, bordaVuln)
	var buf bytes.Buffer
	jsonOut = true
	jsonW = bufio.NewWriter(&buf)
	jsonEnc = json.NewEncoder(jsonW)
	jsonN = 0
	defer func() { jsonOut, jsonW, jsonEnc, jsonN = false, nil, nil, 0 }()

	inicio := time.Now()
	emit("begin", evt{"v": 1, "argv": []string{"-u", s.URL + "/", "-json"},
		"start": inicio.UTC().Format(time.RFC3339)})
	a := rodarContra(t, s.URL+"/", nil)
	a.inicio = inicio
	a.fim(true, "")
	jsonW.Flush()

	linhas := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(linhas) < 3 {
		t.Fatalf("stream curto demais: %q", buf.String())
	}
	var objs []map[string]any
	for i, l := range linhas {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("linha %d não é JSON: %v — %q", i, err, l)
		}
		if m["tool"] != toolName {
			t.Fatalf("linha %d sem tool: %q", i, l)
		}
		if m["kind"] == nil || m["kind"] == "" {
			t.Fatalf("linha %d sem kind: %q", i, l)
		}
		objs = append(objs, m)
	}
	if objs[0]["kind"] != "begin" {
		t.Fatalf("primeira linha é %v, esperava begin", objs[0]["kind"])
	}
	fim := objs[len(objs)-1]
	if fim["kind"] != "end" {
		t.Fatalf("última linha é %v, esperava end", fim["kind"])
	}
	if fim["ok"] != true {
		t.Fatalf("end sem ok:true: %v", fim)
	}
	if _, temErr := fim["err"]; temErr {
		t.Fatalf("end de execução bem-sucedida trouxe err: %v", fim["err"])
	}
	resultados := 0
	for _, m := range objs {
		switch m["kind"] {
		case "begin", "end", "log":
		default:
			resultados++
		}
	}
	if int(fim["count"].(float64)) != resultados {
		t.Fatalf("count=%v e eu contei %d eventos de resultado", fim["count"], resultados)
	}
	if fim["dur_ms"] == nil {
		t.Fatal("end sem dur_ms")
	}
	nt, _ := fim["nao_testado"].(map[string]any)
	if nt == nil || nt["entradas_buster_max"] == nil {
		t.Fatalf("end sem a contagem de entradas criadas: %v", fim["nao_testado"])
	}
	if int(nt["entradas_buster_max"].(float64)) == 0 {
		t.Fatal("entradas_buster=0 depois de uma varredura inteira")
	}
	achou := false
	for _, m := range objs {
		if m["kind"] == "finding" && m["sev"] == "high" {
			achou = true
		}
	}
	if !achou {
		t.Fatalf("o stream não trouxe o achado high:\n%s", buf.String())
	}
}

func TestLerEstadoNaoConfundeMissComHit(t *testing.T) {
	casos := []struct {
		nome   string
		h      http.Header
		estado string
	}{
		{"X-Cache encadeado terminando em HIT",
			http.Header{"X-Cache": {"MISS, HIT"}}, "hit"},
		{"X-Cache encadeado terminando em MISS (a borda regenerou)",
			http.Header{"X-Cache": {"HIT, MISS"}}, "miss"},
		{"Age 0 é entrada recém-criada, não HIT",
			http.Header{"Age": {"0"}}, "miss"},
		{"Age positivo é armazenamento comprovado",
			http.Header{"Age": {"7"}}, "hit"},
		{"CF-Cache-Status DYNAMIC",
			http.Header{"Cf-Cache-Status": {"DYNAMIC"}}, "miss"},
		{"CF-Cache-Status HIT vence o Age 0",
			http.Header{"Cf-Cache-Status": {"HIT"}, "Age": {"0"}}, "hit"},
		{"X-Cache-Hits 0",
			http.Header{"X-Cache-Hits": {"0"}}, "miss"},
		{"X-Varnish com dois xid",
			http.Header{"X-Varnish": {"1234567 7654321"}}, "hit"},
		{"X-Varnish com um xid",
			http.Header{"X-Varnish": {"1234567"}}, "miss"},
		{"sem cabeçalho nenhum",
			http.Header{}, "indeterminado"},
		{"borda presente sem estado declarado",
			http.Header{"Via": {"1.1 varnish"}}, "indeterminado"},
	}
	for _, c := range casos {
		l := lerEstado(c.h)
		if l.Estado != c.estado {
			t.Errorf("%s: estado %q, esperava %q (fonte %q)", c.nome, l.Estado, c.estado, l.Fonte)
		}
	}
	l := lerEstado(http.Header{"Via": {"1.1 varnish"}})
	if !l.Presente {
		t.Error("Via sozinho tem de marcar borda presente")
	}
	l = lerEstado(http.Header{"Cache-Control": {"public, s-maxage=120, max-age=30"}})
	if !l.TTLOK || l.TTL != 120 {
		t.Errorf("s-maxage tem de vencer max-age: %d %v", l.TTL, l.TTLOK)
	}
	if !temVaryEstrela(lerEstado(http.Header{"Vary": {"Accept-Encoding, *"}}).Vary) {
		t.Error("Vary: * não foi reconhecido")
	}
	if !varyContem(lerEstado(http.Header{"Vary": {"accept-encoding, x-forwarded-host"}}).Vary, "X-Forwarded-Host") {
		t.Error("varyContem tem de ignorar caixa")
	}
}

func TestBissecaoIsolaUmDeMuitos(t *testing.T) {
	lista := []string{"a", "b", "c", "d", "e", "f", "g", "h"}
	sondas := 0
	achados := bissecao([][]string{lista}, func(g []string) (bool, bool) {
		sondas++
		for _, h := range g {
			if h == "f" {
				return true, false
			}
		}
		return false, false
	}, func(string) { t.Fatal("nada devia ter sido derrubado") })
	if len(achados) != 1 || achados[0] != "f" {
		t.Fatalf("isolou %v", achados)
	}
	if sondas > 9 {
		t.Fatalf("%d sondas para achar 1 em 8 — a bissecção virou força bruta", sondas)
	}
}

func TestBissecaoTrataDerrubadoComoReparticao(t *testing.T) {
	var caidos []string
	achados := bissecao([][]string{{"a", "b", "c", "d"}}, func(g []string) (bool, bool) {
		if len(g) > 1 {
			return false, true
		}
		if len(g) == 1 && g[0] == "b" {
			return false, true
		}
		for _, h := range g {
			if h == "c" {
				return true, false
			}
		}
		return false, false
	}, func(h string) { caidos = append(caidos, h) })
	if len(achados) != 1 || achados[0] != "c" {
		t.Fatalf("achados %v (grupo derrubado virou negativo?)", achados)
	}
	if len(caidos) != 1 || caidos[0] != "b" {
		t.Fatalf("caídos %v — o 431 individual tem de ser contado como NÃO testado", caidos)
	}
}

func TestCatalogoNaoTestaOMesmoCabecalhoDuasVezes(t *testing.T) {
	l, rep := semRepetidos([]string{"X-HTTP-Method-Override", "X-Http-Method-Override", "X-Real-IP", "x-real-ip"})
	if rep != 2 || len(l) != 2 {
		t.Fatalf("dedupe: %v (%d repetidos)", l, rep)
	}
	if l[0] != "X-HTTP-Method-Override" || l[1] != "X-Real-IP" {
		t.Fatalf("a primeira grafia tem de sobreviver: %v", l)
	}
	if _, rep := semRepetidos(catalogoHdrs); rep != 0 {
		t.Fatalf("o catálogo embutido tem %d cabeçalho(s) repetido(s) depois da canonicalização", rep)
	}
}

func TestFatiarRespeitaLimites(t *testing.T) {
	var lista []string
	for i := 0; i < 100; i++ {
		lista = append(lista, fmt.Sprintf("X-Cabecalho-Numero-%03d", i))
	}
	gs := fatiar(lista, 16)
	soma := 0
	for _, g := range gs {
		if len(g) > maxPorGrupo {
			t.Fatalf("grupo de %d passa do teto de %d", len(g), maxPorGrupo)
		}
		bytes := 0
		for _, h := range g {
			bytes += len(h) + 16 + 4
		}
		if bytes > maxBytesGrupo {
			t.Fatalf("grupo de %d bytes passa do teto de %d", bytes, maxBytesGrupo)
		}
		soma += len(g)
	}
	if soma != len(lista) {
		t.Fatalf("fatiar perdeu cabeçalho: %d de %d", soma, len(lista))
	}
}

func TestComBusterNuncaSaiDoCaminho(t *testing.T) {
	a := &app{o: &opcoes{}}
	casos := []struct{ base, modo string }{
		{"http://alvo.test/", "query"},
		{"http://alvo.test/", "path"},
		{"http://alvo.test/", "both"},
		{"http://alvo.test/pt/home", "path"},
		{"http://alvo.test/pt/home/", "path"},
		{"http://alvo.test/busca?q=1", "query"},
		{"http://alvo.test/busca?q=1", "path"},
		{"http://alvo.test/busca?q=1", "both"},
	}
	for _, c := range casos {
		got := a.comBuster(c.base, c.modo, "deadbeef")
		u, err := url.Parse(got)
		if err != nil {
			t.Fatalf("%s %s: %q não é URL: %v", c.base, c.modo, got, err)
		}
		orig, _ := url.Parse(c.base)
		if u.Host != orig.Host {
			t.Fatalf("%s %s: o buster mudou o HOST: %q", c.base, c.modo, got)
		}
		if !strings.HasPrefix(u.Path, "/") {
			t.Fatalf("%s %s: caminho sem barra inicial: %q", c.base, c.modo, got)
		}
		if !strings.Contains(got, "deadbeef") {
			t.Fatalf("%s %s: perdeu o buster: %q", c.base, c.modo, got)
		}
		if orig.RawQuery != "" && !strings.Contains(got, orig.RawQuery) {
			t.Fatalf("%s %s: perdeu a query original: %q", c.base, c.modo, got)
		}
	}
	if a.comBuster("http://alvo.test/", "query", "aa") == a.comBuster("http://alvo.test/", "query", "bb") {
		t.Fatal("busters diferentes produziram a mesma URL")
	}
}

func TestMontarRawEscreveOQueONetHTTPRecusa(t *testing.T) {
	s := sonda{Metodo: "GET", URL: "http://alvo.test/x?y=1", Raw: true, RawOpts: rawOpts{
		SemHost: true,
		Linhas:  [][2]string{{"Host", "alvo.test"}, {"Host", "atacante.test"}},
	}}
	b, err := montarRaw(s, "ua-teste")
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	if !strings.HasPrefix(got, "GET /x?y=1 HTTP/1.1\r\n") {
		t.Fatalf("request-line: %q", got)
	}
	if !strings.Contains(got, "Host: alvo.test\r\nHost: atacante.test\r\n") {
		t.Fatalf("os dois Host não saíram na ordem: %q", got)
	}
	if strings.Count(got, "Host:") != 2 {
		t.Fatalf("Host duplicado virou %d ocorrências: %q", strings.Count(got, "Host:"), got)
	}

	b, _ = montarRaw(sonda{URL: "http://alvo.test/", Raw: true, RawOpts: rawOpts{
		Linhas: [][2]string{{"X-Forwarded-Host", ""}, {"X-Forwarded-Host", "atacante.test"}},
	}}, "ua")
	if !strings.Contains(string(b), "X-Forwarded-Host:\r\nX-Forwarded-Host: atacante.test\r\n") {
		t.Fatalf("cabeçalho sem valor: %q", b)
	}

	b, _ = montarRaw(sonda{URL: "http://alvo.test/a", Raw: true, RawOpts: rawOpts{
		LinhaPedido: "GET http://atacante.test/a HTTP/1.1",
	}}, "ua")
	if !strings.HasPrefix(string(b), "GET http://atacante.test/a HTTP/1.1\r\nHost: alvo.test\r\n") {
		t.Fatalf("URI absoluta: %q", b)
	}

	if d := dobra("X-Forwarded-Host", "alvo.test", "atacante.test"); d != "X-Forwarded-Host: alvo.test\r\n\tatacante.test" {
		t.Fatalf("dobra: %q", d)
	}

	b, _ = montarRaw(sonda{Metodo: "GET", URL: "http://alvo.test/", Corpo: []byte("callback=x")}, "ua")
	if !strings.Contains(string(b), "Content-Length: 10\r\n") {
		t.Fatalf("Content-Length: %q", b)
	}
	if !strings.Contains(string(b), "Connection: close\r\n\r\ncallback=x") {
		t.Fatalf("fim da requisição: %q", b)
	}
}

func TestVariantesDeceptionNaoDecodificamOsBytes(t *testing.T) {
	quer := map[string]string{
		"sufixo-.css":           "/conta/perfil.css",
		"segmento-/x.css":       "/conta/perfil/x.css",
		"barra-%2fx.css":        "/conta/perfil%2fx.css",
		"cerquilha-%23x.css":    "/conta/perfil%23x.css",
		"interrogacao-%3fx.css": "/conta/perfil%3fx.css",
		"matriz-;x.css":         "/conta/perfil;x.css",
		"prefixo-/%2e":          "/%2econta/perfil",
		"nulo-%00x.css":         "/conta/perfil%00x.css",
		"lf-%0ax.css":           "/conta/perfil%0ax.css",
		"cr-%0dx.css":           "/conta/perfil%0dx.css",
		"tab-%09x.css":          "/conta/perfil%09x.css",
		"barrainv-%5cx.css":     "/conta/perfil%5cx.css",
		"dir-estatico-..":       "/static/..%2fconta/perfil",
		"exato-index.html":      "/conta/perfil%2f%2e%2e%2findex.html",
	}
	u, _ := url.Parse("http://alvo.test/conta/perfil")
	visto := map[string]bool{}
	for _, v := range variantesDeception {
		got := caminhoVariante(u, v)
		visto[v.nome] = true
		if w, ok := quer[v.nome]; ok && got != w {
			t.Errorf("%s: %q, esperava %q", v.nome, got, w)
		}
	}
	for n := range quer {
		if !visto[n] {
			t.Errorf("a variante %s sumiu do catálogo", n)
		}
	}
	s, err := urlVariante("http://alvo.test/conta/perfil", variantesDeception[0], "cafe")
	if err != nil {
		t.Fatal(err)
	}
	if s != "http://alvo.test/conta/perfil.css?hcp=cafe" {
		t.Fatalf("urlVariante: %q", s)
	}
	s, _ = urlVariante("http://alvo.test/conta/perfil?a=1", variantesDeception[5], "cafe")
	if s != "http://alvo.test/conta/perfil%2fx.css?a=1&hcp=cafe" {
		t.Fatalf("urlVariante com query: %q", s)
	}
}

func TestContextoSeparaEcoInocuoDeContextoExecutavel(t *testing.T) {
	casos := []struct{ corpo, classe string }{
		{`<p>host: hcp-abc123</p>`, "body"},
		{`<script src="//hcp-abc123/app.js"></script>`, "script-src"},
		{`<base href="//hcp-abc123/">`, "base-href"},
		{`<link rel="stylesheet" href="//hcp-abc123/a.css">`, "link-href"},
		{`<form action="//hcp-abc123/x">`, "form-action"},
	}
	for _, c := range casos {
		got, trecho := contexto([]byte(c.corpo), "hcp-abc123")
		if got != c.classe {
			t.Errorf("%q: classe %q, esperava %q", c.corpo, got, c.classe)
		}
		if !strings.Contains(trecho, "hcp-abc123") {
			t.Errorf("%q: trecho sem o nonce: %q", c.corpo, trecho)
		}
	}
	if got, _ := contexto([]byte("nada aqui"), "hcp-abc123"); got != "" {
		t.Errorf("achou contexto sem nonce: %q", got)
	}
	r := &resposta{Hdr: http.Header{"Location": {"http://hcp-abc123/x"}}}
	if ok, onde := contemNonce(r, "hcp-abc123"); !ok || onde != "location" {
		t.Errorf("nonce no Location: %v %q", ok, onde)
	}
	r = &resposta{Hdr: http.Header{"X-Eco": {"hcp-abc123"}}}
	if ok, onde := contemNonce(r, "hcp-abc123"); !ok || onde != "header:X-Eco" {
		t.Errorf("nonce em cabeçalho: %v %q", ok, onde)
	}
	r = &resposta{Corpo: []byte("<p>metodo: HCP-ABC123</p>")}
	if ok, onde := contemNonce(r, "hcp-abc123"); !ok || onde != "body (caixa alterada)" {
		t.Errorf("nonce com caixa trocada: %v %q", ok, onde)
	}
	r = &resposta{Corpo: []byte("<p>nada</p>")}
	if ok, _ := contemNonce(r, "hcp-abc123"); ok {
		t.Error("achou nonce que não está lá")
	}
}

func TestFreioNaoPassaDoTeto(t *testing.T) {
	b := novoBalde(rateTeto)
	ctx := context.Background()
	t0 := time.Now()
	for i := 0; i < 6; i++ {
		if err := b.esperar(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(t0); d < 240*time.Millisecond {
		t.Fatalf("6 requisições em %v — o freio de %d req/s não segurou", d, rateTeto)
	}
	ctx2, cancelar := context.WithCancel(context.Background())
	cancelar()
	lento := novoBalde(1)
	lento.esperar(ctx2)
	if err := lento.esperar(ctx2); err == nil {
		t.Fatal("o balde ignorou o contexto cancelado")
	}
}

func TestCarregarHdrsRecusaCRLF(t *testing.T) {
	p := arquivoHdrs(t, "# comentário\nX-Um\n\nX-Dois\r\n")
	l, err := carregarHdrs(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(l) != 2 || l[0] != "X-Um" || l[1] != "X-Dois" {
		t.Fatalf("catálogo: %q", l)
	}
	if !temCRLF("X-Um: a\r\nX-Injetado: b") {
		t.Fatal("temCRLF deixou passar injeção de cabeçalho")
	}
	if temCRLF("X-Normal") {
		t.Fatal("temCRLF acusou cabeçalho normal")
	}
}

func TestNormalizarIgnoraOIdentificadorDaExecucao(t *testing.T) {
	a := []byte("<p>id: aaaa1111</p>")
	b := []byte("<p>id: bbbb2222</p>")
	if normalizar(a, "aaaa1111") != normalizar(b, "bbbb2222") {
		t.Fatal("o buster não foi removido antes de comparar")
	}
	if normalizar(a, "aaaa1111") == normalizar([]byte("<p>id: aaaa1111 x</p>"), "aaaa1111") {
		t.Fatal("normalizar apagou diferença real")
	}
}
