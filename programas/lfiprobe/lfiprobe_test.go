package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func semTeto() *limitador { return novoLimitador(0) }

func TestDescobrirAchaQueryCorpoECookie(t *testing.T) {
	p, err := novoPedido("http://alvo.lab/a/b?page=home&id=2", "POST", "user=x&file=y",
		[]string{"Content-Type: application/x-www-form-urlencoded", "User-Agent: curl/8"}, "sess=abc; lang=pt")
	if err != nil {
		t.Fatal(err)
	}
	querido := map[string]bool{
		"query:id": true, "query:page": true, "body:user": true, "body:file": true,
		"cookie:sess": true, "cookie:lang": true, "header:User-Agent": true, "path": true,
	}
	for _, pt := range p.Descobrir() {
		delete(querido, pt.String())
	}
	if len(querido) > 0 {
		t.Errorf("pontos não encontrados: %v", querido)
	}
}

func TestDescobrirEmCorpoJSON(t *testing.T) {
	p, err := novoPedido("http://alvo.lab/api", "", `{"file":"a.txt","n":80,"opts":{"x":1}}`,
		[]string{"Content-Type: application/json"}, "")
	if err != nil {
		t.Fatal(err)
	}
	var nomes []string
	for _, pt := range p.Descobrir() {
		nomes = append(nomes, pt.String())
	}
	junto := strings.Join(nomes, " ")
	if !strings.Contains(junto, "body:file") || !strings.Contains(junto, "body:n") {
		t.Errorf("campos JSON não viraram pontos: %v", nomes)
	}
	if strings.Contains(junto, "body:opts") {
		t.Errorf("objeto aninhado não deveria virar ponto: %v", nomes)
	}
	if p.Metodo != "POST" {
		t.Errorf("método = %q, queria POST", p.Metodo)
	}
}

func TestResolverRecusaPontoInexistente(t *testing.T) {
	p, _ := novoPedido("http://alvo.lab/?a=1", "", "", nil, "")
	if _, err := p.Resolver([]string{"query:naoexiste"}); err == nil {
		t.Fatal("ponto inexistente foi aceito")
	}
	if _, err := p.Resolver(nil); err == nil {
		t.Fatal("sem -inj deveria falhar dizendo o que fazer")
	}
	if ps, err := p.Resolver([]string{"header:X-Forwarded-For"}); err != nil || len(ps) != 1 {
		t.Errorf("header novo tem de ser aceito: %v %v", ps, err)
	}
}

func TestMontarSubstituiSoOPontoEscolhido(t *testing.T) {
	p, _ := novoPedido("http://alvo.lab/i.php?page=home&id=2", "", "", nil, "sess=abc")
	req, err := p.Montar(ponto{Tipo: "query", Nome: "page"}, "../../etc/passwd")
	if err != nil {
		t.Fatal(err)
	}
	q := req.URL.Query()
	if q.Get("page") != "../../etc/passwd" {
		t.Errorf("payload não entrou: %q", q.Get("page"))
	}
	if q.Get("id") != "2" {
		t.Errorf("o outro parâmetro foi alterado: %q", q.Get("id"))
	}
	if req.Header.Get("Cookie") != "sess=abc" {
		t.Errorf("cookie perdido: %q", req.Header.Get("Cookie"))
	}
	if req.Header.Get("User-Agent") != "lfiprobe" {
		t.Errorf("User-Agent = %q, queria lfiprobe", req.Header.Get("User-Agent"))
	}
}

func TestMontarEmJSONPreservaOCorpoValido(t *testing.T) {
	p, _ := novoPedido("http://alvo.lab/api", "", `{"file":"a.txt","n":2}`,
		[]string{"Content-Type: application/json"}, "")
	req, err := p.Montar(ponto{Tipo: "body", Nome: "file"}, `..\..\windows\win.ini`)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(req.Body)
	if !jsonCorpoValido(string(b)) {
		t.Fatalf("o corpo deixou de ser JSON válido: %s", b)
	}
	if !strings.Contains(string(b), "win.ini") {
		t.Errorf("o payload não entrou no corpo: %s", b)
	}
}

func TestTrocarCookiePreservaOsOutros(t *testing.T) {
	got := trocarCookie("a=1; sess=abc; z=9", "sess", "../../etc/passwd")
	if !strings.Contains(got, "a=1") || !strings.Contains(got, "z=9") ||
		!strings.Contains(got, "sess=../../etc/passwd") {
		t.Errorf("cookie remontado errado: %q", got)
	}
	if got := trocarCookie("a=1", "novo", "x"); !strings.Contains(got, "novo=x") {
		t.Errorf("cookie novo sumiu: %q", got)
	}
}

func TestAvaliarSoConfirmaComProva(t *testing.T) {
	pay := payload{Valor: "../../etc/passwd", Prova: "root:x:"}
	if avaliar(pay, "<html>Warning: include(): failed to open stream</html>").Confirmado {
		t.Error("erro de include virou achado — é justamente o falso positivo a evitar")
	}
	if !avaliar(pay, "<pre>root:x:0:0:root:/root:/bin/bash</pre>").Confirmado {
		t.Error("conteúdo de /etc/passwd não foi reconhecido")
	}
}

func TestPHPFilterDetectaFonteEmBase64(t *testing.T) {
	corpo := `<html>PD9waHAgZGVmaW5lKCdEQl9QQVNTJywnczNuaDQnKTsgPz4gCg==</html>`
	pay := payload{Valor: "php://filter/convert.base64-encode/resource=config.php"}
	v := avaliar(pay, corpo)
	if !v.Confirmado {
		t.Fatal("fonte em base64 não foi reconhecida")
	}
	if !strings.Contains(v.Extra, "DB_PASS") {
		t.Errorf("o fonte decodificado não veio no achado: %q", v.Extra)
	}
}

func TestNenhumPayloadDeLFIExecutaComando(t *testing.T) {
	proibido := []string{";", "|", "&&", "$(", "`", "%0a"}
	for _, p := range payloadsLFI(6, nil) {
		for _, x := range proibido {
			if strings.Contains(p.Valor, x) {
				t.Errorf("payload de LFI com separador de comando %q: %q", x, p.Valor)
			}
		}
	}
}

func TestLimitadorSerializaAsVagas(t *testing.T) {
	lim := novoLimitador(50)
	t0 := time.Now()
	feito := make(chan struct{}, 5)
	for i := 0; i < 5; i++ {
		go func() { lim.esperar(context.Background()); feito <- struct{}{} }()
	}
	for i := 0; i < 5; i++ {
		<-feito
	}
	if d := time.Since(t0); d < 60*time.Millisecond {
		t.Errorf("5 vagas a 50 req/s levaram %s — o teto não segurou", d)
	}
}

func TestLimitadorSemTetoNaoEspera(t *testing.T) {
	lim := novoLimitador(0)
	t0 := time.Now()
	for i := 0; i < 200; i++ {
		lim.esperar(context.Background())
	}
	if d := time.Since(t0); d > 50*time.Millisecond {
		t.Errorf("-rate 0 esperou %s; deveria ser o caminho sem trava", d)
	}
}

func TestLimitadorFreiaEm429ERespeitaRetryAfter(t *testing.T) {
	lim := novoLimitador(0)
	resp := &http.Response{StatusCode: 429, Header: http.Header{}}
	resp.Header.Set("Retry-After", "3")
	lim.observar(resp)
	freadas, intervalo := lim.resumo()
	if freadas != 1 {
		t.Errorf("freadas = %d, queria 1", freadas)
	}
	if intervalo != 3*time.Second {
		t.Errorf("intervalo = %s, queria 3s (o Retry-After manda)", intervalo)
	}
	for i := 0; i < 20; i++ {
		lim.observar(&http.Response{StatusCode: 503, Header: http.Header{}})
	}
	if _, intervalo := lim.resumo(); intervalo > tetoBackoff {
		t.Errorf("o freio passou do teto: %s", intervalo)
	}
	antes, _ := lim.resumo()
	lim.observar(&http.Response{StatusCode: 200, Header: http.Header{}})
	if depois, _ := lim.resumo(); depois != antes {
		t.Error("resposta 200 contou como freada")
	}
}

func TestRateLimiteValeContraAlvoReal(t *testing.T) {
	var chamadas int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&chamadas, 1)
		io.WriteString(w, "ok")
	}))
	defer srv.Close()

	p, _ := novoPedido(srv.URL+"/?x=1", "", "", nil, "")
	pontos, _ := p.Resolver([]string{"query:x"})
	lim := novoLimitador(40)
	t0 := time.Now()
	for i := 0; i < 4; i++ {
		tentar(context.Background(), srv.Client(), p, pontos[0],
			payload{Valor: "x", Prova: "nao-existe"}, 1<<20, oraculo{}, lim)
	}
	if d := time.Since(t0); d < 60*time.Millisecond {
		t.Errorf("4 requisições a 40 req/s levaram %s — o teto não chegou ao envio", d)
	}
	if n := atomic.LoadInt64(&chamadas); n != 4 {
		t.Errorf("o alvo recebeu %d requisições, queria 4", n)
	}
}

func TestLimitadorObedeceOCancelamento(t *testing.T) {
	lim := novoLimitador(0.5)
	lim.esperar(context.Background())
	ctx, cancelar := context.WithCancel(context.Background())
	go func() { time.Sleep(20 * time.Millisecond); cancelar() }()
	t0 := time.Now()
	if err := lim.esperar(ctx); err == nil {
		t.Error("a espera não devolveu o erro do contexto cancelado")
	}
	if d := time.Since(t0); d > time.Second {
		t.Errorf("a espera segurou %s depois do cancelamento", d)
	}
}

func TestFluxoContraAlvoVulneravel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		if strings.Contains(page, "etc/passwd") {
			io.WriteString(w, "<pre>root:x:0:0:root:/root:/bin/bash</pre>")
			return
		}
		io.WriteString(w, "<h1>home</h1>")
	}))
	defer srv.Close()

	p, err := novoPedido(srv.URL+"/i.php?page=home", "", "", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	pontos, err := p.Resolver([]string{"query:page"})
	if err != nil {
		t.Fatal(err)
	}
	achou := false
	for _, pay := range payloadsLFI(4, nil) {
		if r, ok := tentar(context.Background(), srv.Client(), p, pontos[0], pay, 1<<20, oraculo{}, semTeto()); ok {
			achou = true
			if !strings.Contains(r.Ver.Evidencia, "root:x:") {
				t.Errorf("evidência sem o conteúdo lido: %q", r.Ver.Evidencia)
			}
			break
		}
	}
	if !achou {
		t.Error("LFI não foi detectada num alvo que a tem")
	}
}

func TestTokenFracoNaoConfirma(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `<html>acesse http://localhost/ e exporte PATH=/opt/bin no seu shell</html>`)
	}))
	defer srv.Close()

	p, _ := novoPedido(srv.URL+"/i.php?page=home", "", "", nil, "")
	pontos, _ := p.Resolver([]string{"query:page"})
	for _, pay := range payloadsLFI(4, nil) {
		if r, ok := tentar(context.Background(), srv.Client(), p, pontos[0], pay, 1<<20, oraculo{}, semTeto()); ok {
			t.Fatalf("falso positivo por token fraco: payload %q confirmou com prova %q", pay.Valor, r.Ver.Evidencia)
		}
	}
}

func TestHostsConfirmaComAssinaturaForte(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("page"), "etc/hosts") {
			io.WriteString(w, "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost\n")
			return
		}
		io.WriteString(w, "<h1>home</h1>")
	}))
	defer srv.Close()

	p, _ := novoPedido(srv.URL+"/i.php?page=home", "", "", nil, "")
	pontos, _ := p.Resolver([]string{"query:page"})
	achou := false
	for _, pay := range payloadsLFI(4, nil) {
		if r, ok := tentar(context.Background(), srv.Client(), p, pontos[0], pay, 1<<20, oraculo{}, semTeto()); ok && strings.Contains(pay.Valor, "etc/hosts") {
			achou = true
			if !strings.Contains(r.Ver.Evidencia, "localhost") {
				t.Errorf("evidência sem a linha de hosts: %q", r.Ver.Evidencia)
			}
		}
	}
	if !achou {
		t.Error("a linha forte de /etc/hosts não foi reconhecida")
	}
}

func TestEnvironConfirmaPorNUL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("page"), "environ") {
			io.WriteString(w, "USER=root\x00PATH=/usr/local/bin:/usr/bin:/bin\x00HOME=/root\x00")
			return
		}
		io.WriteString(w, "<h1>home</h1>")
	}))
	defer srv.Close()

	p, _ := novoPedido(srv.URL+"/i.php?page=home", "", "", nil, "")
	pontos, _ := p.Resolver([]string{"query:page"})
	achou := false
	for _, pay := range payloadsLFI(4, nil) {
		if _, ok := tentar(context.Background(), srv.Client(), p, pontos[0], pay, 1<<20, oraculo{}, semTeto()); ok && strings.Contains(pay.Valor, "environ") {
			achou = true
		}
	}
	if !achou {
		t.Error("o formato NUL-terminado de /proc/self/environ não foi reconhecido")
	}
}

func TestFluxoContraAlvoQueNaoTemNada(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "<h1>nada aqui</h1><!-- erro: arquivo nao encontrado -->")
	}))
	defer srv.Close()

	p, _ := novoPedido(srv.URL+"/?x=1", "", "", nil, "")
	pontos, _ := p.Resolver([]string{"query:x"})
	for _, pay := range payloadsLFI(4, nil) {
		if _, ok := tentar(context.Background(), srv.Client(), p, pontos[0], pay, 1<<20, oraculo{}, semTeto()); ok {
			t.Fatalf("falso positivo com o payload %q", pay.Valor)
		}
	}
}
