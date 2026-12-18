package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDesafioS256(t *testing.T) {
	const ver = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	const quer = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if got := desafioS256(ver); got != quer {
		t.Fatalf("desafioS256 = %q, RFC 7636 §B diz %q", got, quer)
	}
}

func TestMatrizDeterministica(t *testing.T) {
	quais := map[string]bool{}
	for _, f := range familiasConhecidas {
		quais[f] = true
	}
	a := gerarMatriz("https://app.alvo.lab/cb", "oa.invalid", "deadbeef", "/ir?next=", quais)
	b := gerarMatriz("https://app.alvo.lab/cb", "oa.invalid", "deadbeef", "/ir?next=", quais)
	if len(a) != len(b) {
		t.Fatalf("a matriz não é determinística: %d × %d", len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("variante %d divergiu: %q × %q", i, a[i].Valor, b[i].Valor)
		}
	}
	if len(a) != 38 {
		t.Fatalf("a matriz com -chain tem 38 variantes, veio %d", len(a))
	}
	esperados := map[string]string{
		"dominio/2":   "https://oa.app.alvo.lab/cb",
		"userinfo/1":  "https://app.alvo.lab@oa.invalid/oa/deadbeef/cb",
		"barra/1":     "//oa.invalid/oa/deadbeef/cb",
		"traversal/1": "https://app.alvo.lab/cb/../../oa/deadbeef/cb",
		"encoding/2":  "https://app.alvo.lab%252f%252foa.invalid/oa/deadbeef/cb",
		"unicode/1":   "https://app.alvo.lab。oa.invalid/oa/deadbeef/cb",
		"loopback/1":  "http://127.0.0.1:8000/oa/deadbeef/cb",
	}
	vistos := map[string]string{}
	for _, m := range a {
		vistos[m.Slug()] = m.Valor
	}
	for slug, quer := range esperados {
		if vistos[slug] != quer {
			t.Errorf("%s = %q, esperado %q", slug, vistos[slug], quer)
		}
	}
}

func TestDestinoDoisParsers(t *testing.T) {
	casos := []struct {
		raw, base, wGo, wWhatwg string
		divergiu                bool
	}{
		{"https://app.alvo.lab@oa.invalid/cb", "app.alvo.lab", "oa.invalid", "oa.invalid", false},
		{"https://app.alvo.lab\\@oa.invalid/cb", "app.alvo.lab", "", "app.alvo.lab", true},
		{"/\\oa.invalid/cb", "app.alvo.lab", "app.alvo.lab", "oa.invalid", true},
		{"https://app.alvo.lab。oa.invalid/cb", "app.alvo.lab", "app.alvo.lab。oa.invalid",
			"app.alvo.lab.oa.invalid", true},
		{"/painel", "app.alvo.lab", "app.alvo.lab", "app.alvo.lab", false},
	}
	for _, c := range casos {
		d := analisarDestino(c.raw, c.base)
		if d.Go != c.wGo || d.Whatwg != c.wWhatwg || d.Divergiu != c.divergiu {
			t.Errorf("%q: net/url=%q whatwg=%q divergiu=%v — esperado %q / %q / %v",
				c.raw, d.Go, d.Whatwg, d.Divergiu, c.wGo, c.wWhatwg, c.divergiu)
		}
	}
}

func TestEhOURIRegistrado(t *testing.T) {
	const legit = "https://app.alvo.lab/cb"
	sim := []string{legit, legit + "?code=x", legit + "#access_token=y", legit + "&code=z"}
	nao := []string{legit + "/../../oa/x/cb?code=1", legit + "-correto?code=1", legit + "/?code=1", ""}
	for _, s := range sim {
		if !ehOURIRegistrado(s, legit) {
			t.Errorf("%q devia ser o URI registrado", s)
		}
	}
	for _, s := range nao {
		if ehOURIRegistrado(s, legit) {
			t.Errorf("%q NÃO é o URI registrado", s)
		}
	}
}

func TestSegredoNoFragmento(t *testing.T) {
	tipo, val, onde := segredoDe("https://oa.invalid/cb#access_token=at_1&token_type=bearer&state=oap1")
	if tipo != "access_token" || val != "at_1" || onde != "fragmento" {
		t.Fatalf("segredoDe = %q %q %q", tipo, val, onde)
	}
	if s := stateDe("https://oa.invalid/cb#access_token=at_1&state=oap1"); s != "oap1" {
		t.Fatalf("stateDe = %q", s)
	}
	if tipo, _, _ := segredoDe("https://app.alvo.lab/login?error=invalid_request"); tipo != "nenhum" {
		t.Fatalf("uma URL de erro não carrega segredo, veio %q", tipo)
	}
}

func TestLocationCruSobreviveAoCliente(t *testing.T) {
	const cru = "http://127.0.0.1:9111%2f%2foa.invalid/cb?code=cod_1&state=oap1"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", cru)
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	cli := &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if _, err := cli.Get(srv.URL); err == nil {
		t.Fatal("cli.Do devolveu a resposta: o motivo de roundtrip existir mudou, releia hops.go")
	}
	o := &opcoes{hops: 3, timeout: 5 * time.Second, maxCorpo: 1 << 20, agente: "teste"}
	hops := seguirCadeia(context.Background(), cli, novoLimitador(0), o,
		pedido{metodo: "GET", url: srv.URL}, map[string]bool{})
	if len(hops) != 1 {
		t.Fatalf("esperava 1 hop, veio %d", len(hops))
	}
	if hops[0].Status != 302 || hops[0].Location != cru {
		t.Fatalf("hop = %d %q (erro %q)", hops[0].Status, hops[0].Location, hops[0].Erro)
	}
	if e := estagioMaximo(hops); e != estEmissao {
		t.Fatalf("com code= no Location o estágio é %q, veio %q", estEmissao, e)
	}
}

func calar(t *testing.T) {
	t.Helper()
	antesOut, antesW, antesEnc := jsonOut, jsonW, jsonEnc
	jsonOut = true
	jsonW = bufio.NewWriter(io.Discard)
	jsonEnc = json.NewEncoder(jsonW)
	t.Cleanup(func() { jsonOut, jsonW, jsonEnc = antesOut, antesW, antesEnc })
}

func subirLab(t *testing.T) (base, cbFrouxo, cbCorreto string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	base = "http://" + ln.Addr().String()
	h, cbFrouxo, cbCorreto := labMux(base, "")
	srv := httptest.NewUnstartedServer(h)
	srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	return base, cbFrouxo, cbCorreto
}

func opcoesLab(authURL string) *opcoes {
	return &opcoes{
		url: authURL, cookies: "sid=lab-ana", cookies2: "sid=lab-bob", matriz: "todas",
		troca: true, userinfo: true, pkce: true, estado: true, resptype: true,
		recheck: 8, hops: 6, rate: 0, timeout: 5 * time.Second, maxCorpo: 512 * 1024,
		agente: toolName + "/teste",
	}
}

func authorizeURL(base, cid, ruri string) string {
	return base + "/oauth/authorize?client_id=" + cid + "&redirect_uri=" + escQuery(ruri) +
		"&response_type=code&state=s1"
}

func rodarContra(t *testing.T, authURL string) *app {
	t.Helper()
	calar(t)
	a, err := montar(opcoesLab(authURL))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancelar := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancelar()
	a.rodar(ctx)
	if a.fatal != "" {
		t.Fatalf("a execução morreu: %s", a.fatal)
	}
	return a
}

func tem(a *app, ftype, sev string) bool {
	for _, f := range a.registro {
		if f.Ftype == ftype && f.Sev == sev {
			return true
		}
	}
	return false
}

func resumo(a *app) string {
	var b strings.Builder
	for _, f := range a.registro {
		b.WriteString(f.Sev + "/" + f.Ftype + " ")
	}
	return b.String()
}

func TestAlvoVulneravel(t *testing.T) {
	base, cbFrouxo, _ := subirLab(t)
	a := rodarContra(t, authorizeURL(base, "cliente-frouxo", cbFrouxo))

	if a.c1.EstagioMax != estEmissao {
		t.Fatalf("controle C1 não chegou à emissão (%s): o teste não aconteceu", a.c1.EstagioMax)
	}
	if !tem(a, "oauth-code-vazado", "crit") {
		t.Fatalf("a trinca não fechou. achados: %s", resumo(a))
	}
	var comProva int
	for _, ac := range a.aceitas {
		if ac.Trocado && strings.Contains(ac.Sub, "lab-ana") {
			comProva++
		}
	}
	if comProva == 0 {
		t.Fatal("nenhuma variante aceita fechou troca + /userinfo: falta a prova, não o indício")
	}
	for _, quero := range [][2]string{
		{"pkce-nao-verificado", "crit"},
		{"oauth-code-reutilizavel", "med"},
		{"oauth-token-fragmento", "crit"},
		{"oauth-implicito-habilitado", "low"},
	} {
		if !tem(a, quero[0], quero[1]) {
			t.Errorf("faltou %s/%s. achados: %s", quero[1], quero[0], resumo(a))
		}
	}
}

func TestAlvoCorrigido(t *testing.T) {
	base, _, cbCorreto := subirLab(t)
	a := rodarContra(t, authorizeURL(base, "cliente-correto", cbCorreto))

	if a.c1.EstagioMax != estEmissao {
		t.Fatalf("controle C1 não chegou à emissão (%s): este teste não provaria nada", a.c1.EstagioMax)
	}
	if a.hist[estEmissao] < 2 {
		t.Fatalf("só %d tentativas chegaram à emissão: o alvo corrigido não foi exercitado",
			a.hist[estEmissao])
	}
	if a.pararMotivo != "" {
		t.Fatalf("a bateria parou antes do fim (%s): a ausência de achado não vale", a.pararMotivo)
	}
	if len(a.registro) != 0 {
		t.Fatalf("FALSO POSITIVO no alvo corrigido: %s", resumo(a))
	}
	if len(a.aceitas) != 0 {
		t.Fatalf("o alvo corrigido aceitou %d variante(s) para fora", len(a.aceitas))
	}
}

func TestSemSessaoNaoAfirmaNada(t *testing.T) {
	calar(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/login?volte=x")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	o := opcoesLab(authorizeURL(srv.URL, "cliente-frouxo", srv.URL+"/cb"))
	o.cookies, o.cookies2 = "", ""
	a, err := montar(o)
	if err != nil {
		t.Fatal(err)
	}
	a.rodar(context.Background())
	if a.hist[estEmissao] != 0 {
		t.Fatalf("nada devia ter chegado à emissão, veio %d", a.hist[estEmissao])
	}
	if len(a.registro) != 1 || a.registro[0].Ftype != "oauth-oraculo-cego" {
		t.Fatalf("esperava só o oráculo cego, veio: %s", resumo(a))
	}
	if a.pararMotivo == "" {
		t.Fatal("a ferramenta parou sem declarar o motivo")
	}
}

func TestASQueAceitaTudoParaNaMatriz(t *testing.T) {
	calar(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ruri := r.URL.Query().Get("redirect_uri")
		sep := "?"
		if strings.Contains(ruri, "?") {
			sep = "&"
		}
		w.Header().Set("Location", ruri+sep+"code=cod_1&state="+r.URL.Query().Get("state"))
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	o := opcoesLab(authorizeURL(srv.URL, "qualquer", srv.URL+"/cb"))
	o.troca, o.userinfo, o.pkce, o.estado, o.resptype = false, false, false, false, false
	a, err := montar(o)
	if err != nil {
		t.Fatal(err)
	}
	a.rodar(context.Background())
	if !strings.Contains(a.pararMotivo, "qualquer redirect_uri") {
		t.Fatalf("motivo da parada = %q", a.pararMotivo)
	}
	if a.total != 2 {
		t.Fatalf("depois do C2 aceito só os 2 controles deviam ter rodado, veio %d", a.total)
	}
	if !tem(a, "oauth-redirect-aceito", "high") {
		t.Fatalf("o controle C2 aceito tinha de virar achado. veio: %s", resumo(a))
	}
}

func TestFamiliaInvalidaEhErro(t *testing.T) {
	o := opcoesLab("http://127.0.0.1:1/authorize?client_id=x&redirect_uri=http%3A%2F%2Fa%2Fcb")
	o.matriz = "nao-existe"
	if _, err := montar(o); err == nil {
		t.Fatal("família inexistente tinha de ser recusada em -matriz")
	}
}
