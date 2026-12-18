package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fake struct {
	ln       net.Listener
	honraTE  bool
	ecoCorpo bool
	fecha    bool
	instavel bool
	mudo     bool
	n        atomic.Int64
}

func novoFake(t *testing.T, f *fake) *fake {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.ln = ln
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.atender(c)
		}
	}()
	return f
}

func (f *fake) url() string { return "http://" + f.ln.Addr().String() + "/" }

func (f *fake) atender(c net.Conn) {
	defer c.Close()
	if f.mudo {
		time.Sleep(1500 * time.Millisecond)
		return
	}
	br := bufio.NewReader(c)
	for {
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		metodo, caminho, corpo, _, err := lerReqFake(br, f.honraTE)
		if err != nil {
			return
		}
		n := f.n.Add(1)
		c.SetWriteDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write(f.responder(metodo, caminho, corpo, n)); err != nil {
			return
		}
		if f.fecha {
			return
		}
	}
}

func (f *fake) responder(metodo, caminho string, corpo []byte, n int64) []byte {
	status, frase := 200, "OK"
	var body string
	switch {
	case f.ecoCorpo && len(corpo) > 0:
		body = "recebido de " + metodo + ": " + string(corpo)
	case caminho == "/":
		body = "<html><title>vitrine</title><body>loja</body></html>"
	default:
		status, frase = 404, "Not Found"
		body = "no such path: " + caminho + "\n"
	}
	if f.instavel {
		body += fmt.Sprintf("<!-- pedido %d -->", n)
	}
	conn := "keep-alive"
	if f.fecha {
		conn = "close"
	}
	return []byte(fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: text/html\r\nContent-Length: %d\r\n"+
		"Connection: %s\r\n\r\n%s", status, frase, len(body), conn, body))
}

func lerReqFake(br *bufio.Reader, honraTE bool) (metodo, caminho string, corpo, bruto []byte, err error) {
	linha, err := br.ReadString('\n')
	if err != nil {
		return "", "", nil, nil, err
	}
	bruto = append(bruto, linha...)
	campos := strings.Fields(strings.TrimRight(linha, "\r\n"))
	if len(campos) < 2 {
		return "", "", nil, nil, fmt.Errorf("linha de pedido inválida: %q", linha)
	}
	metodo, caminho = campos[0], campos[1]
	var cl int
	te := false
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			return "", "", nil, nil, err
		}
		bruto = append(bruto, l...)
		l = strings.TrimRight(l, "\r\n")
		if l == "" {
			break
		}
		i := strings.IndexByte(l, ':')
		if i < 0 {
			continue
		}
		nome := strings.ToLower(strings.TrimSpace(l[:i]))
		valor := strings.ToLower(strings.TrimSpace(l[i+1:]))
		switch nome {
		case "content-length":
			cl, _ = strconv.Atoi(valor)
		case "transfer-encoding":
			if strings.Contains(valor, "chunked") {
				te = true
			}
		}
	}
	switch {
	case te && honraTE:
		for {
			l, err := br.ReadString('\n')
			if err != nil {
				return "", "", nil, nil, err
			}
			bruto = append(bruto, l...)
			s := strings.TrimRight(l, "\r\n")
			if i := strings.IndexByte(s, ';'); i >= 0 {
				s = s[:i]
			}
			n, err := strconv.ParseInt(strings.TrimSpace(s), 16, 64)
			if err != nil {
				return "", "", nil, nil, fmt.Errorf("chunk inválido %q", s)
			}
			if n == 0 {
				fim, _ := br.ReadString('\n')
				return metodo, caminho, corpo, append(bruto, fim...), nil
			}
			buf := make([]byte, n)
			if _, err := readFull(br, buf); err != nil {
				return "", "", nil, nil, err
			}
			corpo = append(corpo, buf...)
			bruto = append(bruto, buf...)
			fim, _ := br.ReadString('\n')
			bruto = append(bruto, fim...)
		}
	case cl > 0:
		buf := make([]byte, cl)
		if _, err := readFull(br, buf); err != nil {
			return "", "", nil, nil, err
		}
		corpo, bruto = buf, append(bruto, buf...)
	}
	return metodo, caminho, corpo, bruto, nil
}

func readFull(br *bufio.Reader, b []byte) (int, error) {
	lido := 0
	for lido < len(b) {
		n, err := br.Read(b[lido:])
		lido += n
		if err != nil {
			return lido, err
		}
	}
	return lido, nil
}

type parDesync struct {
	ln      net.Listener
	back    *fake
	frontTE bool
}

func novoPar(t *testing.T, frontTE, backTE bool) *parDesync {
	t.Helper()
	p := &parDesync{back: novoFake(t, &fake{honraTE: backTE}), frontTE: frontTE}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p.ln = ln
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.atender(c)
		}
	}()
	return p
}

func (p *parDesync) url() string { return "http://" + p.ln.Addr().String() + "/" }

func (p *parDesync) atender(c net.Conn) {
	defer c.Close()
	up, err := net.Dial("tcp", p.back.ln.Addr().String())
	if err != nil {
		return
	}
	defer up.Close()
	brC, brU := bufio.NewReader(c), bufio.NewReader(up)
	for {
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, _, _, bruto, err := lerReqFake(brC, p.frontTE)
		if err != nil {
			return
		}
		up.SetWriteDeadline(time.Now().Add(3 * time.Second))
		if _, err := up.Write(bruto); err != nil {
			return
		}
		up.SetReadDeadline(time.Now().Add(3 * time.Second))
		resp, err := lerRespFake(brU)
		if err != nil {
			return
		}
		c.SetWriteDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write(resp); err != nil {
			return
		}
	}
}

func lerRespFake(br *bufio.Reader) ([]byte, error) {
	var bruto []byte
	l, err := br.ReadString('\n')
	if err != nil {
		return nil, err
	}
	bruto = append(bruto, l...)
	cl := 0
	for {
		h, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		bruto = append(bruto, h...)
		h = strings.TrimRight(h, "\r\n")
		if h == "" {
			break
		}
		if i := strings.IndexByte(h, ':'); i > 0 &&
			strings.EqualFold(strings.TrimSpace(h[:i]), "content-length") {
			cl, _ = strconv.Atoi(strings.TrimSpace(h[i+1:]))
		}
	}
	if cl > 0 {
		buf := make([]byte, cl)
		if _, err := readFull(br, buf); err != nil {
			return nil, err
		}
		bruto = append(bruto, buf...)
	}
	return bruto, nil
}

func opcoesTeste(classe string) *opcoes {
	o := &opcoes{
		ua: "desync-test/1", c: 1, rate: 0,
		timeout: 2 * time.Second, espera: 900 * time.Millisecond,
		rodadas: 1, semTempo: true, nControle: 3, forcaH1: true,
		maxCorpo: 64 * 1024,
	}
	if classe != "" {
		o.classes = strings.Split(classe, ",")
	}
	return o
}

func rodar(t *testing.T, urlAlvo string, o *opcoes) (*controles, []*achado) {
	t.Helper()
	a, err := parseAlvo(urlAlvo)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	lim := novoLimitador(o.rate)
	ctrl := medirReusoEEstabilidade(ctx, a, o, lim, o.nControle)
	if ctrl.Erro != "" {
		t.Fatalf("controle não falou com o alvo: %s", ctrl.Erro)
	}
	if !ctrl.Reusa {
		return ctrl, nil
	}
	return ctrl, rodarSondas(ctx, a, o, lim, ctrl, catalogo(o), nil)
}

func contar(acs []*achado) map[string]int {
	m := map[string]int{}
	for _, ac := range acs {
		m[ac.Veredito]++
	}
	return m
}

func TestVulneravelCLTEConfirmaPeloNonce(t *testing.T) {
	p := novoPar(t, false, true)
	o := opcoesTeste("cl.te")
	o.c = 2
	ctrl, acs := rodar(t, p.url(), o)

	if !ctrl.Reusa || !ctrl.Estavel {
		t.Fatalf("controle deveria passar: reusa=%v estavel=%v (%s)", ctrl.Reusa, ctrl.Estavel, ctrl.MotivoReuso)
	}
	if len(acs) < 8 {
		t.Fatalf("esperava a matriz curada de CL.TE, vieram %d variantes", len(acs))
	}
	c := contar(acs)
	if c["confirmado"] == 0 {
		for _, ac := range acs {
			t.Logf("%-30s %-12s %s %s", ac.Variante, ac.Veredito, ac.Erro, ac.Prova)
		}
		t.Fatal("nenhuma variante confirmada contra um par que dessincroniza de propósito")
	}
	t.Logf("confirmadas %d de %d variantes", c["confirmado"], len(acs))

	achouPadrao := false
	for _, ac := range acs {
		if ac.Veredito != "confirmado" {
			continue
		}
		if ac.Variante == "CL.TE/padrao" {
			achouPadrao = true
		}
		if !strings.Contains(ac.Prova, ac.Nonce) {
			t.Errorf("%s: prova sem o nonce: %q", ac.Variante, ac.Prova)
		}
		if !temNonce(ac.Canon, ac.Nonce) && !temNonce(ac.Extra, ac.Nonce) {
			t.Errorf("%s: confirmado sem o nonce na resposta #2 nem na sobra", ac.Variante)
		}
		if !ac.MesmoFio {
			t.Errorf("%s: confirmado sem a prova de socket único", ac.Variante)
		}
		if ac.Seq == 0 {
			t.Errorf("%s: confirmado sem o número de ordem do socket", ac.Variante)
		}
		if ac.Canon == nil || ac.Canon.Status != 404 {
			t.Errorf("%s: a resposta #2 devia ser o 404 de /<nonce>: %v", ac.Variante, ac.Canon)
		}
	}
	if !achouPadrao {
		t.Error("a variante base CL.TE/padrao não foi confirmada")
	}
}

func TestVulneravelTECLConfirma(t *testing.T) {
	p := novoPar(t, true, false)
	ctrl, acs := rodar(t, p.url(), opcoesTeste("te.cl"))
	if !ctrl.Reusa {
		t.Fatalf("controle: %s", ctrl.MotivoReuso)
	}
	if contar(acs)["confirmado"] == 0 {
		for _, ac := range acs {
			t.Logf("%-30s %-12s %s", ac.Variante, ac.Veredito, ac.Prova)
		}
		t.Fatal("TE.CL não confirmou contra um par front(TE) + back(CL)")
	}
	for _, ac := range acs {
		if ac.Veredito == "confirmado" && ac.Extra != nil {
			t.Errorf("%s: veio uma TERCEIRA resposta — isso seria pipelining, não contrabando", ac.Variante)
		}
	}
}

func TestPipeliningNaoEhContrabando(t *testing.T) {
	f := novoFake(t, &fake{honraTE: false})
	ctrl, acs := rodar(t, f.url(), opcoesTeste("te.cl"))
	if !ctrl.Reusa {
		t.Fatalf("controle: %s", ctrl.MotivoReuso)
	}
	viuTres, viuNonce := false, false
	for _, ac := range acs {
		if ac.Extra != nil {
			viuTres = true
		}
		if temNonce(ac.Canon, ac.Nonce) {
			viuNonce = true
		}
		if ac.Veredito == "confirmado" {
			t.Errorf("FALSO POSITIVO: %s confirmado num servidor único que só fez pipelining: %s",
				ac.Variante, ac.Prova)
		}
	}
	if !viuTres || !viuNonce {
		t.Fatalf("o teste não mediu o que devia (3ª resposta=%v, nonce na #2=%v)", viuTres, viuNonce)
	}
}

func servidorCorrigido(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><title>vitrine</title><body>loja</body></html>")
			return
		}
		w.WriteHeader(404)
		fmt.Fprintf(w, "no such path: %s\n", r.URL.Path)
	}))
	t.Cleanup(s.Close)
	return s
}

func TestCorrigidoNaoAcha(t *testing.T) {
	s := servidorCorrigido(t)
	o := opcoesTeste("")
	o.todasTE = true
	ctrl, acs := rodar(t, s.URL+"/", o)

	if !ctrl.Reusa {
		t.Fatalf("o controle de reuso falhou contra o net/http: %s", ctrl.MotivoReuso)
	}
	if !ctrl.Estavel {
		t.Fatalf("o GET canônico do net/http deveria ser estável: %v", ctrl.Assinaturas)
	}
	if len(acs) < 36 {
		t.Fatalf("a matriz inteira deveria ter 36 variantes, vieram %d", len(acs))
	}
	for _, ac := range acs {
		if ac.Veredito == "confirmado" || ac.Veredito == "indicio" {
			t.Errorf("FALSO POSITIVO em %s (%s): %s | #1 %s | #2 %s | extra %s",
				ac.Variante, ac.Veredito, ac.Prova, ac.Env.resumo(), ac.Canon.resumo(), ac.Extra.resumo())
		}
	}
	c := contar(acs)
	t.Logf("corrigido: %d defendidas, %d nada, %d erro (0 confirmadas, 0 indícios)",
		c["defendido"], c["nada"], c["erro"])
	if c["defendido"] == 0 {
		t.Error("nenhuma variante foi RECUSADA pela borda — o net/http devia responder 400 ao CL+TE")
	}
}

func TestCorrigidoParDeDoisHopsNaoAcha(t *testing.T) {
	back := servidorCorrigido(t)
	u, err := url.Parse(back.URL)
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(httputil.NewSingleHostReverseProxy(u))
	t.Cleanup(front.Close)

	o := opcoesTeste("")
	o.todasTE = true
	ctrl, acs := rodar(t, front.URL+"/", o)
	if !ctrl.Reusa || !ctrl.Estavel {
		t.Fatalf("controle no par corrigido: reusa=%v estavel=%v (%s)",
			ctrl.Reusa, ctrl.Estavel, ctrl.MotivoReuso)
	}
	for _, ac := range acs {
		if ac.Veredito == "confirmado" || ac.Veredito == "indicio" {
			t.Errorf("FALSO POSITIVO no par corrigido: %s (%s): %s | #1 %s | #2 %s | extra %s",
				ac.Variante, ac.Veredito, ac.Prova, ac.Env.resumo(), ac.Canon.resumo(), ac.Extra.resumo())
		}
	}
	c := contar(acs)
	t.Logf("par corrigido: %d defendidas, %d nada, %d erro em %d variantes",
		c["defendido"], c["nada"], c["erro"], len(acs))
}

func TestEcoDoCorpoNaoEhProva(t *testing.T) {
	f := novoFake(t, &fake{honraTE: false, ecoCorpo: true})
	ctrl, acs := rodar(t, f.url(), opcoesTeste("cl.te"))
	if !ctrl.Reusa {
		t.Fatalf("controle: %s", ctrl.MotivoReuso)
	}
	viuEco := false
	for _, ac := range acs {
		if temNonce(ac.Env, ac.Nonce) {
			viuEco = true
		}
		if ac.Veredito == "confirmado" {
			t.Errorf("FALSO POSITIVO: %s confirmado só porque o alvo ecoou o corpo: %s",
				ac.Variante, ac.Prova)
		}
	}
	if !viuEco {
		t.Fatal("o servidor de eco não ecoou: o teste não mediu o que devia")
	}
}

func TestBordaQueFechaParaAFerramenta(t *testing.T) {
	f := novoFake(t, &fake{fecha: true})
	a, _ := parseAlvo(f.url())
	o := opcoesTeste("")
	c := medirReusoEEstabilidade(context.Background(), a, o, novoLimitador(0), 3)
	if c.Reusa {
		t.Fatal("borda que responde Connection: close não pode contar como fila reusável")
	}
	if !strings.Contains(c.MotivoReuso, "close") {
		t.Fatalf("o motivo tem de dizer por quê: %q", c.MotivoReuso)
	}
}

func TestCanonicoInstavelInvalidaOraculo(t *testing.T) {
	f := novoFake(t, &fake{instavel: true})
	a, _ := parseAlvo(f.url())
	c := medirReusoEEstabilidade(context.Background(), a, opcoesTeste(""), novoLimitador(0), 3)
	if !c.Reusa {
		t.Fatalf("a borda reusa: %s", c.MotivoReuso)
	}
	if c.Estavel {
		t.Fatal("corpo diferente a cada resposta não pode passar por canônico estável")
	}
	if !strings.Contains(c.texto(), "INSTÁVEL") {
		t.Fatalf("o texto do controle tem de declarar a instabilidade:\n%s", c.texto())
	}
}

func TestAlvoMudoNaoDerruba(t *testing.T) {
	f := novoFake(t, &fake{mudo: true})
	a, _ := parseAlvo(f.url())
	o := opcoesTeste("")
	o.timeout = 300 * time.Millisecond
	c := medirReusoEEstabilidade(context.Background(), a, o, novoLimitador(0), 3)
	if c.Reusa || c.Estavel {
		t.Fatalf("alvo mudo não pode passar em controle: %+v", c)
	}
	if c.MotivoReuso == "" {
		t.Fatal("controle sem motivo impresso")
	}
	if !strings.Contains(c.texto(), "não medido") {
		t.Fatalf("o texto tem de dizer que não mediu:\n%s", c.texto())
	}
}

func TestBytesDaSondaCLTE(t *testing.T) {
	a, _ := parseAlvo("http://alvo.local:8080/carrinho")
	o := opcoesTeste("")
	b := string(montarCLTE("Transfer-Encoding: chunked")(a, o, "deadbeef"))
	if !strings.HasPrefix(b, "POST /carrinho HTTP/1.1\r\nHost: alvo.local:8080\r\n") {
		t.Fatalf("cabeça errada:\n%q", b)
	}
	if !strings.Contains(b, "Content-Length: ") || !strings.Contains(b, "Transfer-Encoding: chunked\r\n") {
		t.Fatalf("a sonda CL.TE precisa dos DOIS cabeçalhos:\n%q", b)
	}
	i := strings.Index(b, "\r\n\r\n")
	corpo := b[i+4:]
	var declarado int
	for _, l := range strings.Split(b[:i], "\r\n") {
		if strings.HasPrefix(l, "Content-Length: ") {
			declarado, _ = strconv.Atoi(strings.TrimPrefix(l, "Content-Length: "))
		}
	}
	if declarado != len(corpo) {
		t.Fatalf("Content-Length %d ≠ corpo %d: o front tem de aceitar a requisição", declarado, len(corpo))
	}
	if !strings.HasPrefix(corpo, "0\r\n\r\nGET /deadbeef HTTP/1.1\r\n") {
		t.Fatalf("o prefixo contrabandeado não está depois do chunk 0:\n%q", corpo)
	}
	if !strings.HasSuffix(corpo, "X-Desync-Pad: ") {
		t.Fatalf("o prefixo tem de terminar com cabeçalho PENDURADO:\n%q", corpo)
	}
}

func TestCanonicoNaoCarregaONonce(t *testing.T) {
	a, _ := parseAlvo("http://alvo.local/")
	b := string(requisicaoCanonica(a, opcoesTeste(""), "2"))
	if strings.Contains(b, "Desync-Marker") {
		t.Fatalf("a requisição #2 não pode carregar marcador de prefixo:\n%q", b)
	}
	if !strings.HasPrefix(b, "GET / HTTP/1.1\r\n") || !strings.HasSuffix(b, "\r\n\r\n") {
		t.Fatalf("a #2 tem de ser um GET banal:\n%q", b)
	}
}

func TestJulgarSemEvidenciaNaoConfirma(t *testing.T) {
	c := &controles{Reusa: true, Estavel: true, Canon: &resposta{Status: 200, Corpo: []byte("x")}}
	ac := &achado{Nonce: "aa11", Env: &resposta{Status: 200, Corpo: []byte("y")},
		Canon: &resposta{Status: 200, Corpo: []byte("x")},
		Ctrl:  &resposta{Status: 404, Corpo: []byte("nao existe")}}
	if v, _ := julgar(ac, c); v != "nada" {
		t.Fatalf("sem eco, sem sobra e com o canônico igual ao controle o veredito é nada, veio %q", v)
	}
}

func TestAssinaturaSeparaCorposDeMesmoTamanho(t *testing.T) {
	x := (&resposta{Status: 200, Corpo: []byte("true")}).assinatura()
	y := (&resposta{Status: 200, Corpo: []byte("fals")}).assinatura()
	if x == y {
		t.Fatal("dois corpos diferentes de mesmo tamanho não podem ter a mesma assinatura")
	}
}

func TestHPACKIdaEVolta(t *testing.T) {
	campos := []campo{{":method", "POST"}, {":path", "/a"},
		{"transfer-encoding", "chunked"}, {"x-desync", "1\r\nX-Fim: 1"}}
	got, err := novoDecod(4096).decodificar(hpackBloco(campos))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(campos) {
		t.Fatalf("%d campos de volta, esperava %d", len(got), len(campos))
	}
	for i := range campos {
		if got[i] != campos[i] {
			t.Fatalf("campo %d: %+v ≠ %+v", i, got[i], campos[i])
		}
	}
}
