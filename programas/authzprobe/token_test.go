package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// alvoToken imita a API de exportação: emitir exige ser membro; baixar só exige o token.
type alvoToken struct {
	mu        sync.Mutex
	n         int
	tokens    map[string]string // token -> quem emitiu
	membro    map[string]bool
	corrigido bool // baixar confere se quem emitiu ainda é membro
	sessao    bool // baixar também exige a sessão de quem emitiu
	expirou   bool
	dados     string
}

func novoAlvo() *alvoToken {
	return &alvoToken{tokens: map[string]string{}, membro: map[string]bool{"Bearer A": true, "Bearer B": true},
		dados: strings.Repeat("pedido;cliente;valor\n", 40)}
}

func (a *alvoToken) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	auth := r.Header.Get("Authorization")
	if r.URL.Path == "/nonce" {
		if r.Method != "POST" || !a.membro[auth] {
			http.Error(w, "proibido", 403)
			return
		}
		a.n++
		t := fmt.Sprintf("f0d809bf-27ab-47d5-96a8-%012d", a.n)
		a.tokens[t] = auth
		fmt.Fprintf(w, `{"data":{"jti_uuid":%q},"tipo":"nonce"}`, t)
		return
	}
	t := r.URL.Query().Get("access_token")
	quem, ok := a.tokens[t]
	if !ok || a.expirou || (a.corrigido && !a.membro[quem]) || (a.sessao && auth != quem) {
		http.Error(w, "token inválido", 401)
		return
	}
	delete(a.tokens, t)
	io.WriteString(w, a.dados)
}

type cenario struct {
	t   *testing.T
	a   *alvoToken
	srv *httptest.Server
	arq string
}

func montar(t *testing.T) *cenario {
	a := novoAlvo()
	srv := httptest.NewServer(a)
	t.Cleanup(srv.Close)
	return &cenario{t, a, srv, filepath.Join(t.TempDir(), "tokens.json")}
}

func (c *cenario) opcoes() opcoes {
	return opcoes{url: c.srv.URL + "/baixar?access_token=" + marcadorToken, metodo: "GET", maxCorpo: 1 << 20,
		emitir: c.srv.URL + "/nonce", emitirMetodo: "POST", campo: "data.jti_uuid", quantos: 3,
		dono: listaFlag{"Authorization: Bearer A"}, como: listaFlag{"Authorization: Bearer B"}}
}

// achados roda f e devolve os ftype/sev emitidos e as mensagens de log.
func achados(t *testing.T, f func() error) (string, string) {
	t.Helper()
	var err error
	saida := capturarJSON(t, func() { err = f() })
	if err != nil {
		t.Fatal(err)
	}
	var fs, logs []string
	for _, e := range saida {
		switch e["kind"] {
		case "finding":
			fs = append(fs, fmt.Sprintf("%v/%v", e["ftype"], e["sev"]))
		case "log":
			logs = append(logs, fmt.Sprint(e["msg"]))
		}
	}
	return strings.Join(fs, " "), strings.Join(logs, "\n")
}

func (c *cenario) fase1(dono bool) {
	c.t.Helper()
	o := c.opcoes()
	o.guardar = c.arq
	if !dono {
		o.dono = nil
	}
	if err := guardarTokens(context.Background(), c.srv.Client(), o, novoLimitador(0)); err != nil {
		c.t.Fatal(err)
	}
}

func (c *cenario) fase2(marca string) (string, string) {
	c.t.Helper()
	o := c.opcoes()
	o.apos, o.marca = c.arq, marca
	return achados(c.t, func() error {
		return usarGuardados(context.Background(), c.srv.Client(), o, novoLimitador(0))
	})
}

func (c *cenario) revogar(novo string) {
	c.a.mu.Lock()
	defer c.a.mu.Unlock()
	c.a.membro["Bearer B"] = false
	c.a.dados += novo
}

func TestTokenSobreviveARevogacao(t *testing.T) {
	c := montar(t)
	c.fase1(true)
	if st, err := os.Stat(c.arq); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("o arquivo guarda tokens vivos e devia ser 0600: %v %v", st.Mode(), err)
	}
	c.revogar("pedido-novo-7781")
	if f, _ := c.fase2("pedido-novo-7781"); f != "autorizacao-obsoleta/high" {
		t.Errorf("achados = %q", f)
	}
	// ainda há tokens guardados; sem prova de dado novo a severidade cai
	if f, _ := c.fase2("texto-que-nao-existe"); f != "autorizacao-obsoleta/med" {
		t.Errorf("sem a marca: achados = %q", f)
	}
}

func TestAlvoCorrigidoNaoVira(t *testing.T) {
	c := montar(t)
	c.a.corrigido = true
	c.fase1(true)
	c.revogar("")
	if f, l := c.fase2("x"); f != "" || strings.Contains(l, "inconclusivo") {
		t.Errorf("alvo corrigido: achados=%q logs=%q; queria uma negativa limpa", f, l)
	}
}

func TestFase2InconclusivaSemControles(t *testing.T) {
	casos := []struct {
		nome    string
		dono    bool
		prepara func(c *cenario)
		quer    string
	}{
		{"acesso não revogado", true, func(c *cenario) {}, "AINDA emite"},
		{"token expirado", true, func(c *cenario) { c.revogar(""); c.a.expirou = true }, "expiração"},
		{"sem token do dono", false, func(c *cenario) { c.revogar(""); c.a.expirou = true }, "separar revogação de expiração"},
	}
	for _, k := range casos {
		t.Run(k.nome, func(t *testing.T) {
			c := montar(t)
			c.fase1(k.dono)
			k.prepara(c)
			if f, l := c.fase2(""); f != "" || !strings.Contains(l, k.quer) {
				t.Errorf("achados=%q logs=%q; queria inconclusivo com %q", f, l, k.quer)
			}
		})
	}
}

func TestTokenPresoASessaoTambemEMedido(t *testing.T) {
	c := montar(t)
	c.a.sessao = true
	c.fase1(true)
	c.revogar("novo-1")
	if f, _ := c.fase2("novo-1"); f != "autorizacao-obsoleta/high" {
		t.Errorf("achados = %q", f)
	}
}

func TestGuardarNaoSobrescreve(t *testing.T) {
	c := montar(t)
	c.fase1(true)
	antes, _ := os.ReadFile(c.arq)
	o := c.opcoes()
	o.guardar = c.arq
	if guardarTokens(context.Background(), c.srv.Client(), o, novoLimitador(0)) == nil {
		t.Error("sobrescreveu tokens guardados")
	}
	if depois, _ := os.ReadFile(c.arq); string(depois) != string(antes) {
		t.Error("o arquivo mudou")
	}
}

func TestModoAComToken(t *testing.T) {
	roda := func(c *cenario) (string, string) {
		return achados(t, func() error {
			return trocarIdentidadeComToken(context.Background(), c.srv.Client(), c.opcoes(), novoLimitador(0))
		})
	}
	c := montar(t)
	if f, _ := roda(c); f != "idor-confirmada/high token-ao-portador/low" {
		t.Errorf("B emite e lê: %q", f)
	}
	c = montar(t)
	c.a.membro["Bearer B"] = false
	if f, _ := roda(c); f != "token-ao-portador/low" {
		t.Errorf("B não emite: %q", f)
	}
	c = montar(t)
	c.a.sessao = true
	c.a.membro["Bearer B"] = false
	if f, _ := roda(c); f != "" {
		t.Errorf("alvo que confere tudo: %q", f)
	}
}

// O falso negativo que motivou o modo C: o -dono gastava o token e o resto era recusado.
func TestModoAAvisaRecursoDeUsoUnico(t *testing.T) {
	c := montar(t)
	o := c.opcoes()
	tok, _, err := emitir(context.Background(), c.srv.Client(), o, o.dono, novoLimitador(0))
	if err != nil || tok == "" {
		t.Fatal(tok, err)
	}
	o.url = c.srv.URL + "/baixar?access_token=" + tok
	f, l := achados(t, func() error {
		return trocarIdentidade(context.Background(), c.srv.Client(), o, novoLimitador(0))
	})
	if f != "" || !strings.Contains(l, "uso único") {
		t.Errorf("achados=%q logs=%q", f, l)
	}
}

// O portão de escopo só vê a linha de comando: o arquivo não pode decidir o alvo.
func TestFase2RecusaAlvoDiferenteDoArquivo(t *testing.T) {
	c := montar(t)
	c.fase1(true)
	for _, muda := range []func(o *opcoes){
		func(o *opcoes) { o.url = "http://outro.lab/baixar?access_token=" + marcadorToken },
		func(o *opcoes) { o.emitir = "http://outro.lab/nonce" },
	} {
		o := c.opcoes()
		o.apos = c.arq
		muda(&o)
		if err := usarGuardados(context.Background(), c.srv.Client(), o, novoLimitador(0)); err == nil {
			t.Error("aceitou alvo que não é o da fase 1")
		}
	}
}

func TestExtrairToken(t *testing.T) {
	casos := []struct{ corpo, campo, quer string }{
		{`{"jti_uuid":"abc"}`, "", "abc"},
		{`{"data":{"t":"abc"},"x":"y"}`, "data.t", "abc"},
		{`[{"t":"abc"}]`, "0.t", "abc"},
		{"abc-123\n", "", "abc-123"},
		{`{"a":"1","b":"2"}`, "", ""},
		{`{"a":"1"}`, "b", ""},
		{"<html>entre</html>", "", ""},
	}
	for _, c := range casos {
		got, err := extrairToken([]byte(c.corpo), c.campo)
		if got != c.quer || (err == nil) != (c.quer != "") {
			t.Errorf("%s campo=%q: %q, %v", c.corpo, c.campo, got, err)
		}
	}
}

func TestTokenInvalidoMantemAForma(t *testing.T) {
	m := "f0d809bf-27ab-47d5-96a8-5a40db245d36"
	got := tokenInvalido(m)
	if got == m || len(got) != len(m) || strings.Count(got, "-") != 4 || strings.Trim(got, "0123456789abcdef-") != "" {
		t.Errorf("%q", got)
	}
	if got := tokenInvalido("----"); got == "----" {
		t.Error("devolveu o próprio modelo")
	}
}

func TestConferirToken(t *testing.T) {
	com := "http://a/x?t=" + marcadorToken
	casos := []struct {
		o  opcoes
		ok bool
	}{
		{opcoes{url: "http://a/x"}, true},
		{opcoes{url: com}, false},
		{opcoes{url: "http://a/x", emitir: "http://a/n"}, false},
		{opcoes{url: com, emitir: "http://a/n", emitirMetodo: "POST"}, true},
		{opcoes{url: com, emitir: "http://a/n", emitirMetodo: "DELETE"}, false},
		{opcoes{url: com, emitir: "http://a/n", emitirMetodo: "POST", guardar: "f", quantos: 99}, false},
		{opcoes{url: "http://a/x", guardar: "f", quantos: 1}, false},
		{opcoes{apos: "f"}, false},
		{opcoes{apos: "f", url: com, emitir: "http://a/n", emitirMetodo: "POST", marca: "m"}, true},
		{opcoes{apos: "f", guardar: "g", quantos: 1, url: com, emitir: "http://a/n", emitirMetodo: "POST"}, false},
		{opcoes{url: "http://a/x", marca: "m"}, false},
	}
	for i, c := range casos {
		if msg := conferirToken(c.o); (msg == "") != c.ok {
			t.Errorf("caso %d: %q", i, msg)
		}
	}
}
