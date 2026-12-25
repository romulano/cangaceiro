package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestIndentacao(t *testing.T) {
	// compacto numa linha → 0
	if n := indentacao([]byte(`{"a":1}`)); n != 0 {
		t.Errorf("compacto: esperava 0, veio %d", n)
	}
	// pretty com 2 espaços
	if n := indentacao([]byte("{\n  \"a\": 1\n}")); n != 2 {
		t.Errorf("2 espaços: veio %d", n)
	}
	// regressão: quebra/espaço antes do '{' não pode zerar a medição
	if n := indentacao([]byte("\n   {\n       \"a\": 1\n}")); n != 7 {
		t.Errorf("com espaço inicial: esperava 7, veio %d", n)
	}
}

func TestCarriers(t *testing.T) {
	cs := carriers(`"x":1`)
	if len(cs) != 2 {
		t.Fatalf("esperava 2 carriers, veio %d", len(cs))
	}
	if !strings.Contains(cs[0], "__proto__") || !strings.Contains(cs[1], "constructor") {
		t.Errorf("carriers não cobrem os dois caminhos: %v", cs)
	}
}

// Um endpoint que ecoa/persiste qualquer input (mass-assignment) NÃO prova
// prototype pollution: o controle negativo (chave plana) refletido deve fazer
// testaReflexao recusar, sem falso-positivo.
func TestReflexaoControleNegativoEvitaFalsoPositivo(t *testing.T) {
	var ultimo string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			b, _ := io.ReadAll(r.Body)
			ultimo = string(b)
		}
		io.WriteString(w, ultimo) // reflete sempre o último corpo recebido
	}))
	defer srv.Close()

	o := &opcoes{url: srv.URL, probe: srv.URL, metodo: "POST", data: "{}", ua: "t", timeout: 5 * time.Second}
	if testaReflexao(http.DefaultClient, o) {
		t.Error("eco de input (mass-assignment) não deveria contar como prototype pollution")
	}
}
