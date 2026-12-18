package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIgualUsaStatusETamanhoComMargem(t *testing.T) {
	base := resposta{status: 200, tam: 4000}
	if !base.igual(resposta{status: 200, tam: 4100}) {
		t.Error("100 bytes em 4000 (CSRF, timestamp) foram tratados como resposta diferente")
	}
	if base.igual(resposta{status: 200, tam: 9000}) {
		t.Error("5 kB de diferença passaram como igual")
	}
	if base.igual(resposta{status: 403, tam: 4000}) {
		t.Error("status diferente passou como igual")
	}
	if p := (resposta{status: 404, tam: 10}); !p.igual(resposta{status: 404, tam: 28}) {
		t.Error("a margem mínima não se aplicou a uma resposta pequena")
	}
}

func TestLerIDsFaixaEArquivo(t *testing.T) {
	got, err := lerIDs(opcoes{ids: "10-13"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "10,11,12,13" {
		t.Errorf("faixa errada: %v", got)
	}
	if _, err := lerIDs(opcoes{ids: "abc"}); err == nil {
		t.Error("faixa inválida foi aceita")
	}
	if _, err := lerIDs(opcoes{ids: "10-5"}); err == nil {
		t.Error("faixa invertida foi aceita")
	}
	if _, err := lerIDs(opcoes{ids: "1-9999999"}); err == nil {
		t.Error("faixa gigante foi aceita")
	}
}

func TestTrocarSubstituiOMarcador(t *testing.T) {
	if got := trocar("http://a/nota/FUZZ/pdf", "42"); got != "http://a/nota/42/pdf" {
		t.Errorf("troca errada: %q", got)
	}
	if got := trocar("id=FUZZ&outro=FUZZ", "7"); got != "id=7&outro=7" {
		t.Errorf("troca parcial: %q", got)
	}
}

func alvoDeAcesso(vazado bool) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth == "" {
			w.WriteHeader(401)
			io.WriteString(w, "faça login")
			return
		}
		if auth != "Bearer A" && !vazado {
			w.WriteHeader(403)
			io.WriteString(w, "sem permissão")
			return
		}
		io.WriteString(w, `{"id":1043,"dono":"a","texto":"conteúdo privado do usuário A"}`)
	}))
}

func TestModoAAchaOIDOR(t *testing.T) {
	srv := alvoDeAcesso(true)
	defer srv.Close()
	o := opcoes{url: srv.URL + "/nota/1043", metodo: "GET", maxCorpo: 1 << 20,
		dono: listaFlag{"Authorization: Bearer A"}, como: listaFlag{"Authorization: Bearer B"}}
	lim := novoLimitador(0)
	dono, _ := pedir(context.Background(), srv.Client(), o, o.url, "", o.dono, lim)
	outro, _ := pedir(context.Background(), srv.Client(), o, o.url, "", o.como, lim)
	anon, _ := pedir(context.Background(), srv.Client(), o, o.url, "", nil, lim)
	if !outro.igual(dono) {
		t.Fatalf("o vazamento não foi reconhecido: outro=%v dono=%v", outro, dono)
	}
	if outro.soma != dono.soma {
		t.Error("as respostas são o mesmo recurso e os hashes diferem")
	}
	if anon.igual(dono) {
		t.Error("a resposta anônima foi tratada como igual à do dono")
	}
}

func TestModoANaoAcusaQuandoOControleFunciona(t *testing.T) {
	srv := alvoDeAcesso(false)
	defer srv.Close()
	o := opcoes{url: srv.URL + "/nota/1043", metodo: "GET", maxCorpo: 1 << 20,
		dono: listaFlag{"Authorization: Bearer A"}, como: listaFlag{"Authorization: Bearer B"}}
	lim := novoLimitador(0)
	dono, _ := pedir(context.Background(), srv.Client(), o, o.url, "", o.dono, lim)
	outro, _ := pedir(context.Background(), srv.Client(), o, o.url, "", o.como, lim)
	if outro.igual(dono) {
		t.Errorf("falso positivo: 403 (%v) foi tratado como igual ao 200 do dono (%v)", outro, dono)
	}
}

func TestModoAExigeDono(t *testing.T) {
	o := opcoes{url: "http://alvo/nota/1", metodo: "GET"}
	err := trocarIdentidade(context.Background(), http.DefaultClient, o, novoLimitador(0))
	if err == nil || !strings.Contains(err.Error(), "-dono") {
		t.Errorf("erro = %v; queria a recusa explicando que falta -dono", err)
	}
}

func TestRecursoPublicoParaAVarredura(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "<h1>documentação pública</h1>")
	}))
	defer srv.Close()
	o := opcoes{url: srv.URL + "/docs", metodo: "GET", maxCorpo: 1 << 20,
		dono: listaFlag{"Authorization: Bearer A"}, como: listaFlag{"Authorization: Bearer B"}}
	lim := novoLimitador(0)
	dono, _ := pedir(context.Background(), srv.Client(), o, o.url, "", o.dono, lim)
	anon, _ := pedir(context.Background(), srv.Client(), o, o.url, "", nil, lim)
	if !dono.igual(anon) {
		t.Fatal("o teste não montou um recurso público")
	}
	if err := trocarIdentidade(context.Background(), srv.Client(), o, lim); err != nil {
		t.Errorf("recurso público virou erro: %v", err)
	}
}

func alvoEnumeravel(vazado bool) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/nota/")
		existe := len(id) == 4 && strings.HasPrefix(id, "100")
		switch {
		case !existe:
			w.WriteHeader(404)
			io.WriteString(w, "não encontrada")
		case id == "1007" || vazado:
			fmt.Fprintf(w, `{"id":%s,"texto":"conteúdo da nota %s aqui"}`, id, id)
		default:
			w.WriteHeader(403)
			io.WriteString(w, "sem permissão para esta nota")
		}
	}))
}

func TestModoBSeparaConfirmadaDeEnumeravel(t *testing.T) {
	srv := alvoEnumeravel(false)
	defer srv.Close()
	o := opcoes{url: srv.URL + "/nota/FUZZ", metodo: "GET", ids: "1000-1010", seu: "1007",
		maxCorpo: 1 << 20, threads: 4, como: listaFlag{"Authorization: Bearer B"}}
	lim := novoLimitador(0)
	base, _ := pedir(context.Background(), srv.Client(), o, trocar(o.url, "99999999"), "", o.como, lim)
	controle, _ := pedir(context.Background(), srv.Client(), o, trocar(o.url, o.seu), "", o.como, lim)
	if base.igual(controle) {
		t.Fatal("base e controle ficaram iguais — o alvo do teste está errado")
	}
	for _, id := range []string{"1001", "1005"} {
		r, _ := pedir(context.Background(), srv.Client(), o, trocar(o.url, id), "", o.como, lim)
		if r.igual(controle) {
			t.Errorf("id %s (403) foi tratado como igual ao controle (200)", id)
		}
		if r.igual(base) {
			t.Errorf("id %s (403) foi tratado como igual à base (404) — a enumeração passaria batida", id)
		}
	}
}

func TestModoBConfirmaQuandoVaza(t *testing.T) {
	srv := alvoEnumeravel(true)
	defer srv.Close()
	o := opcoes{url: srv.URL + "/nota/FUZZ", metodo: "GET", ids: "1000-1010", seu: "1007",
		maxCorpo: 1 << 20, threads: 4, como: listaFlag{"Authorization: Bearer B"}}
	lim := novoLimitador(0)
	base, _ := pedir(context.Background(), srv.Client(), o, trocar(o.url, "99999999"), "", o.como, lim)
	controle, _ := pedir(context.Background(), srv.Client(), o, trocar(o.url, o.seu), "", o.como, lim)
	r, _ := pedir(context.Background(), srv.Client(), o, trocar(o.url, "1001"), "", o.como, lim)
	if r.igual(base) {
		t.Fatal("a nota vazada respondeu como um id inexistente")
	}
	if !r.igual(controle) {
		t.Errorf("a nota vazada (%v) não casou com o controle (%v)", r, controle)
	}
	if r.soma == controle.soma {
		t.Error("o corpo é idêntico ao do próprio recurso — seria template, não dado de terceiro")
	}
}

func TestFuzzESemListaSaoIncompativeis(t *testing.T) {
	casos := []struct {
		url, ids string
		valido   bool
	}{
		{"http://a/n/FUZZ", "1-9", true},
		{"http://a/n/1", "", true},
		{"http://a/n/FUZZ", "", false},
		{"http://a/n/1", "1-9", false},
	}
	for _, c := range casos {
		temFuzz := strings.Contains(c.url, marcador)
		temLista := c.ids != ""
		if (temFuzz == temLista) != c.valido {
			t.Errorf("%q + ids=%q: validade esperada %v", c.url, c.ids, c.valido)
		}
	}
}
