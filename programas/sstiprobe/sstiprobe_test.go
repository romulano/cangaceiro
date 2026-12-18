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

func TestAvaliouLeSoEntreOsMarcadores(t *testing.T) {
	c := conta{A: 1234, B: 5678, Esperado: "7006652"}
	corpo := `<p>pedido 7006652</p><p>zaaa7006652qbbb</p>`
	entre, ok := avaliou(corpo, c, "zaaa", "qbbb")
	if !ok || entre != "7006652" {
		t.Fatalf("entre = %q ok = %v", entre, ok)
	}
	if _, ok := avaliou(`<p>pedido 7006652</p>`, c, "zaaa", "qbbb"); ok {
		t.Error("leu um número solto da página como se fosse a avaliação")
	}
}

func TestEcoNaoEAvaliacao(t *testing.T) {
	c := conta{A: 1234, B: 5678, Esperado: "7006652"}
	for _, entre := range []string{"{{1234*5678}}", "${1234*5678}", "<%= 1234*5678 %>"} {
		if !ecoou(entre, c) {
			t.Errorf("%q não foi reconhecido como eco", entre)
		}
	}
	if ecoou("7006652", c) {
		t.Error("o resultado da conta foi tratado como eco")
	}
}

func TestContaTemFatoresGrandes(t *testing.T) {
	for i := 0; i < 50; i++ {
		c := novaConta()
		if c.A < 1000 || c.B < 1000 {
			t.Fatalf("fator pequeno demais: %d*%d", c.A, c.B)
		}
		if c.Esperado != fmt.Sprint(c.A*c.B) {
			t.Fatalf("esperado errado: %q para %d*%d", c.Esperado, c.A, c.B)
		}
		if len(c.Esperado) < 7 {
			t.Fatalf("produto curto demais para ser inconfundível: %s", c.Esperado)
		}
	}
}

func TestTodoMotorMontaPayloadValido(t *testing.T) {
	c := conta{A: 1234, B: 5678, Esperado: "7006652"}
	for _, m := range motores {
		p := m.payload(c, "zaaa", "qbbb")
		if !strings.Contains(p, "1234*5678") {
			t.Errorf("%s: payload sem a conta: %q", m.Nome, p)
		}
		if !strings.HasPrefix(p, "zaaa") || !strings.HasSuffix(p, "qbbb") {
			t.Errorf("%s: payload sem os marcadores: %q", m.Nome, p)
		}
		if strings.Contains(p, "MISSING") || strings.Contains(p, "%!") {
			t.Errorf("%s: molde mal escrito: %q", m.Nome, p)
		}
		if m.Escalada == "" {
			t.Errorf("%s: sem caminho de escalada impresso", m.Nome)
		}
	}
}

func TestFluxoContraAlvoComTemplate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "<h1>olá "+renderJinjaFalso(r.URL.Query().Get("nome"))+"</h1>")
	}))
	defer srv.Close()

	p, _ := novoPedido(srv.URL+"/?nome=joao", "", "", nil, "")
	pontos, _ := p.Resolver([]string{"query:nome"})
	o := opcoes{url: srv.URL, maxCorpo: 1 << 20}
	achou := false
	for _, m := range motores {
		r, estado := tentar(context.Background(), srv.Client(), p, pontos[0], m, o, novoLimitador(0))
		if estado != "ok" {
			continue
		}
		achou = true
		if !strings.Contains(m.Molde, "{{") {
			t.Errorf("confirmou a sintaxe errada: %s", m.Nome)
		}
		if !strings.Contains(r.Entre, r.Conta.Esperado) {
			t.Errorf("prova = %q, queria conter %q", r.Entre, r.Conta.Esperado)
		}
	}
	if !achou {
		t.Error("SSTI não foi detectado num alvo que renderiza template")
	}
}

func renderJinjaFalso(s string) string {
	for {
		i := strings.Index(s, "{{")
		if i < 0 {
			return s
		}
		j := strings.Index(s[i:], "}}")
		if j < 0 {
			return s
		}
		expr := s[i+2 : i+j]
		var a, b int
		if _, err := fmt.Sscanf(strings.TrimSpace(expr), "%d*%d", &a, &b); err != nil {
			return s
		}
		s = s[:i] + fmt.Sprint(a*b) + s[i+j+2:]
	}
}

func TestAlvoQueSoRefleteNaoViraAchado(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "<h1>olá "+r.URL.Query().Get("nome")+"</h1>")
	}))
	defer srv.Close()

	p, _ := novoPedido(srv.URL+"/?nome=joao", "", "", nil, "")
	pontos, _ := p.Resolver([]string{"query:nome"})
	o := opcoes{url: srv.URL, maxCorpo: 1 << 20}
	ecos := 0
	for _, m := range motores {
		_, estado := tentar(context.Background(), srv.Client(), p, pontos[0], m, o, novoLimitador(0))
		if estado == "ok" {
			t.Fatalf("falso positivo com a sintaxe %s", m.Nome)
		}
		if estado == "eco" {
			ecos++
		}
	}
	if ecos == 0 {
		t.Error("nenhum eco foi contado — a mensagem final não teria como explicar o que houve")
	}
}

func TestAlvoInerte(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "<h1>página fixa</h1>")
	}))
	defer srv.Close()

	p, _ := novoPedido(srv.URL+"/?nome=joao", "", "", nil, "")
	pontos, _ := p.Resolver([]string{"query:nome"})
	o := opcoes{url: srv.URL, maxCorpo: 1 << 20}
	for _, m := range motores {
		if _, estado := tentar(context.Background(), srv.Client(), p, pontos[0], m, o, novoLimitador(0)); estado != "nada" {
			t.Errorf("%s: estado = %q num alvo inerte", m.Nome, estado)
		}
	}
}
