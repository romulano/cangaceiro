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
	p, err := novoPedido("http://alvo.lab/a/b?host=1&id=2", "POST", "user=x&cmd=y",
		[]string{"Content-Type: application/x-www-form-urlencoded", "User-Agent: curl/8"}, "sess=abc; lang=pt")
	if err != nil {
		t.Fatal(err)
	}
	querido := map[string]bool{
		"query:id": true, "query:host": true, "body:user": true, "body:cmd": true,
		"cookie:sess": true, "cookie:lang": true, "header:User-Agent": true, "path": true,
	}
	for _, pt := range p.Descobrir() {
		delete(querido, pt.String())
	}
	if len(querido) > 0 {
		t.Errorf("pontos não encontrados: %v", querido)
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

func TestMontarEmJSONPreservaOCorpoValido(t *testing.T) {
	p, _ := novoPedido("http://alvo.lab/api", "", `{"host":"1.1.1.1","n":2}`,
		[]string{"Content-Type: application/json"}, "")
	req, err := p.Montar(ponto{Tipo: "body", Nome: "host"}, "`echo x$((13*37))`")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(req.Body)
	if !jsonCorpoValido(string(b)) {
		t.Fatalf("o corpo deixou de ser JSON válido: %s", b)
	}
	if !strings.Contains(string(b), "13*37") {
		t.Errorf("o payload não entrou no corpo: %s", b)
	}
}

func TestMontarUsaOAgenteDestaFerramenta(t *testing.T) {
	p, _ := novoPedido("http://alvo.lab/?a=1", "", "", nil, "")
	req, _ := p.Montar(ponto{Tipo: "query", Nome: "a"}, ";id")
	if req.Header.Get("User-Agent") != "rceprobe" {
		t.Errorf("User-Agent = %q, queria rceprobe", req.Header.Get("User-Agent"))
	}
}

func TestTrocarCookiePreservaOsOutros(t *testing.T) {
	got := trocarCookie("a=1; sess=abc; z=9", "sess", ";id")
	if !strings.Contains(got, "a=1") || !strings.Contains(got, "z=9") ||
		!strings.Contains(got, "sess=;id") {
		t.Errorf("cookie remontado errado: %q", got)
	}
}

func TestRCEExigeOResultadoDaConta(t *testing.T) {
	p := novaProvaRCE()
	pays := payloadsRCE(p)
	var algum payload
	for _, x := range pays {
		if strings.Contains(x.Valor, "$((13*37))") {
			algum = x
			break
		}
	}
	if algum.Valor == "" {
		t.Fatal("nenhum payload com a conta")
	}
	eco := "<pre>pinging " + algum.Valor + "</pre>"
	if avaliar(algum, eco).Confirmado {
		t.Error("eco do payload contou como execução")
	}
	real := "<pre>pinging " + p.Esperado + "</pre>"
	if !avaliar(algum, real).Confirmado {
		t.Error("o resultado da conta não foi reconhecido")
	}
}

func TestErroNaoViraAchado(t *testing.T) {
	p := novaProvaRCE()
	for _, pay := range payloadsRCE(p) {
		if avaliar(pay, "<b>Fatal error</b>: sh: 1: Syntax error: unexpected token").Confirmado {
			t.Errorf("erro de shell virou achado com %q", pay.Valor)
		}
	}
}

func TestTodoPayloadDeEcoTemMolde(t *testing.T) {
	for _, pay := range payloadsRCE(novaProvaRCE()) {
		if pay.Molde == "" {
			t.Errorf("payload sem molde: %q", pay.Valor)
		}
		if !strings.Contains(pay.Molde, "%s") {
			t.Errorf("molde sem lugar para o comando: %q", pay.Molde)
		}
	}
}

func TestRecortarSaidaDoComando(t *testing.T) {
	p := novaProvaRCE()
	_, ini, fim := comandoDelimitado(p, "id")
	corpo := "<html><pre>lixo " + ini + "\nuid=0(root)\n" + fim + " mais lixo</pre></html>"
	got, ok := recortar(corpo, ini, fim)
	if !ok || got != "uid=0(root)" {
		t.Errorf("recorte errado: %q (ok=%v)", got, ok)
	}
	if _, ok := recortar("<html>nada</html>", ini, fim); ok {
		t.Error("recortou de uma resposta sem marcador")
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
			payload{Valor: "x", Prova: "nao-existe"}, 1<<20, lim)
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
		host := r.URL.Query().Get("host")
		saida := "pinging " + host
		for _, sep := range []string{";", "|", "&&", "||", "&"} {
			if i := strings.Index(host, sep); i >= 0 {
				saida = "pinging " + host[:i] + " " + executarFalso(host[i+len(sep):])
				break
			}
		}
		io.WriteString(w, "<pre>"+saida+"</pre>")
	}))
	defer srv.Close()

	p, _ := novoPedido(srv.URL+"/ping?host=127.0.0.1", "", "", nil, "")
	pontos, _ := p.Resolver([]string{"query:host"})
	prova := novaProvaRCE()
	achou := false
	for _, pay := range payloadsRCE(prova) {
		if r, ok := tentar(context.Background(), srv.Client(), p, pontos[0], pay, 1<<20, semTeto()); ok {
			achou = true
			if !strings.Contains(r.Ver.Evidencia, prova.Esperado) {
				t.Errorf("evidência sem o resultado da conta: %q", r.Ver.Evidencia)
			}
			break
		}
	}
	if !achou {
		t.Error("RCE não foi detectado num alvo que o tem")
	}
}

func executarFalso(cmd string) string {
	cmd = strings.TrimSpace(cmd)
	if !strings.HasPrefix(cmd, "echo ") {
		return ""
	}
	return strings.ReplaceAll(strings.TrimPrefix(cmd, "echo "), "$((13*37))", "481")
}

func TestFluxoContraAlvoQueNaoTemNada(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "<h1>eco: "+r.URL.Query().Get("x")+"</h1>")
	}))
	defer srv.Close()

	p, _ := novoPedido(srv.URL+"/?x=1", "", "", nil, "")
	pontos, _ := p.Resolver([]string{"query:x"})
	for _, pay := range payloadsRCE(novaProvaRCE()) {
		if _, ok := tentar(context.Background(), srv.Client(), p, pontos[0], pay, 1<<20, semTeto()); ok {
			t.Fatalf("falso positivo com o payload %q", pay.Valor)
		}
	}
}
