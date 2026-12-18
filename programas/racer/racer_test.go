package main

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

const burpCru = "PUT /tenants/t250/me/steps/500029/complete HTTP/2\r\n" +
	"Host: api.comunitive.app\r\n" +
	"Content-Length: 231\r\n" +
	"Authorization: Bearer eyJ0eXAi.aaa.bbb\r\n" +
	"Content-Type: application/json\r\n" +
	"Accept-Encoding: gzip, deflate, br\r\n" +
	"\r\n" +
	"{\"step_id\":500029}\n"

func TestParseRaw(t *testing.T) {
	r, err := parseEntrada([]byte(burpCru))
	if err != nil {
		t.Fatal(err)
	}
	if r.Method != "PUT" || r.Path != "/tenants/t250/me/steps/500029/complete" {
		t.Fatalf("linha de pedido: %q %q", r.Method, r.Path)
	}
	if r.Host != "api.comunitive.app" || r.Scheme != "https" || r.Proto != "HTTP/2" {
		t.Fatalf("destino: %q %q %q", r.Host, r.Scheme, r.Proto)
	}
	if string(r.Body) != `{"step_id":500029}` {
		t.Fatalf("corpo: %q", r.Body)
	}
	if r.get("Content-Length") != "" {
		t.Fatal("Content-Length do arquivo foi repassado")
	}
	if r.get("Authorization") == "" {
		t.Fatal("perdeu o Authorization")
	}
	if r.porta() != "443" || r.addr() != "api.comunitive.app:443" {
		t.Fatalf("addr: %q", r.addr())
	}
}

func TestParseCurl(t *testing.T) {
	cmd := `curl 'https://api.alvo.app/v1/redeem?x=1' \
  -X POST \
  -H 'Content-Type: application/json' \
  -H $'Authorization: Bearer abc' \
  -b 'sid=xyz' \
  --data-raw '{"coupon":"FREE"}' \
  --compressed`
	r, err := parseEntrada([]byte(cmd))
	if err != nil {
		t.Fatal(err)
	}
	if r.Method != "POST" || r.Path != "/v1/redeem?x=1" || r.Host != "api.alvo.app" {
		t.Fatalf("%q %q %q", r.Method, r.Path, r.Host)
	}
	if string(r.Body) != `{"coupon":"FREE"}` {
		t.Fatalf("corpo: %q", r.Body)
	}
	if r.get("Cookie") != "sid=xyz" || r.get("Authorization") != "Bearer abc" {
		t.Fatalf("cabeçalhos: %+v", r.Headers)
	}
}

func TestCurlSemMetodoNemCorpo(t *testing.T) {
	r, err := parseEntrada([]byte(`curl -k "http://alvo.local:8080/a b" -A "meu-ua"`))
	if err != nil {
		t.Fatal(err)
	}
	if r.Method != "GET" || r.Scheme != "http" || r.porta() != "8080" {
		t.Fatalf("%q %q %q", r.Method, r.Scheme, r.porta())
	}
	if r.get("User-Agent") != "meu-ua" {
		t.Fatalf("ua: %q", r.get("User-Agent"))
	}
}

func TestSubst(t *testing.T) {
	if got := subst("id-{{n}}", 7); got != "id-7" {
		t.Fatalf("n: %q", got)
	}
	a, b := subst("{{rand}}", 1), subst("{{rand}}", 1)
	if a == b || len(a) != 16 {
		t.Fatalf("rand: %q %q", a, b)
	}
	if u := subst("{{uuid}}", 1); len(u) != 36 {
		t.Fatalf("uuid: %q", u)
	}
	if got := subst("sem marcador", 3); got != "sem marcador" {
		t.Fatal(got)
	}
}

func TestMontarHTTP1RecalculaTamanho(t *testing.T) {
	r, _ := parseEntrada([]byte(burpCru))
	b := string(montarHTTP1(r, &opcoes{}, 1))
	if want := "Content-Length: 18\r\n"; !contains(b, want) {
		t.Fatalf("faltou %q em:\n%s", want, b)
	}
	if !contains(b, "PUT /tenants/t250/me/steps/500029/complete HTTP/1.1\r\n") ||
		!contains(b, "Host: api.comunitive.app\r\n") {
		t.Fatalf("cabeça errada:\n%s", b)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestAgruparSeparaCorposDeMesmoTamanho(t *testing.T) {
	res := []resultado{
		{N: 1, Status: 200, Len: 12, Corpo: []byte(`{"r":"aaaa"}`)},
		{N: 2, Status: 200, Len: 12, Corpo: []byte(`{"r":"bbbb"}`)},
		{N: 3, Status: 200, Len: 12, Corpo: []byte(`{"r":"aaaa"}`)},
	}
	gs, _ := agrupar(res)
	if len(gs) != 2 {
		t.Fatalf("esperava 2 grupos (corpos diferentes), veio %d", len(gs))
	}
	if gs[0].n != 2 || gs[1].n != 1 {
		t.Fatalf("contagem errada: %d e %d", gs[0].n, gs[1].n)
	}
}

func TestAgruparSeparaPorFonte(t *testing.T) {
	res := []resultado{
		{N: 1, Fonte: 0, Status: 200, Corpo: []byte("x")},
		{N: 2, Fonte: 1, Status: 200, Corpo: []byte("x")},
	}
	gs, _ := agrupar(res)
	if len(gs) != 2 {
		t.Fatalf("entradas diferentes têm de virar grupos diferentes, veio %d", len(gs))
	}
}

func TestPreviaUmaLinha(t *testing.T) {
	if got := previa([]byte("{\n  \"ok\": true\n}")); got != `  { "ok": true }` {
		t.Fatalf("previa: %q", got)
	}
	if got := previa([]byte{0x1f, 0x8b, 0x08}); got != "  (corpo binário)" {
		t.Fatalf("binário: %q", got)
	}
	if got := previa(nil); got != "" {
		t.Fatalf("vazio: %q", got)
	}
}

func TestEscreverBlocoRespeitaMaxFrame(t *testing.T) {
	var buf bytes.Buffer
	fr := http2.NewFramer(&buf, &buf)
	bloco := bytes.Repeat([]byte{0x41}, 40000)
	esc := func(f func() error) error { return f() }
	if err := escreverBloco(fr, esc, 1, bloco, 16384); err != nil {
		t.Fatal(err)
	}
	rd := http2.NewFramer(nil, &buf)
	var tipos []string
	var soma int
	for {
		f, err := rd.ReadFrame()
		if err != nil {
			break
		}
		if f.Header().Length > 16384 {
			t.Fatalf("quadro de %d bytes acima do MAX_FRAME_SIZE", f.Header().Length)
		}
		soma += int(f.Header().Length)
		tipos = append(tipos, f.Header().Type.String())
	}
	if soma != len(bloco) {
		t.Fatalf("bloco truncado: %d de %d bytes", soma, len(bloco))
	}
	if len(tipos) != 3 || tipos[0] != "HEADERS" || tipos[1] != "CONTINUATION" || tipos[2] != "CONTINUATION" {
		t.Fatalf("sequência de quadros errada: %v", tipos)
	}
}

func TestControleFluxoEspera(t *testing.T) {
	f := novoFluxo()
	f.ajustarInicial(10)
	f.novoStream(1)
	if err := f.pegar(1, 10); err != nil {
		t.Fatal(err)
	}
	liberado := make(chan error, 1)
	go func() { liberado <- f.pegar(1, 5) }()
	select {
	case <-liberado:
		t.Fatal("passou sem crédito de janela")
	case <-time.After(50 * time.Millisecond):
	}
	f.creditar(1, 5)
	select {
	case err := <-liberado:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("não acordou depois do WINDOW_UPDATE")
	}
}

func TestControleFluxoFalhaAcorda(t *testing.T) {
	f := novoFluxo()
	f.novoStream(1)
	go func() {
		time.Sleep(20 * time.Millisecond)
		f.falhar(errors.New("conexão caiu"))
	}()
	if err := f.pegar(1, 1<<20); err == nil {
		t.Fatal("esperava erro quando a conexão morre")
	}
}
