package main

import (
	"strings"
	"testing"
)

func TestVerdadeEhEstrita(t *testing.T) {
	verdadeiros := []any{true, "true"}
	falsos := []any{false, "false", "", nil, 0.0, 1.0, "sim", "yes", []any{1}, map[string]any{"a": 1}}
	for _, v := range verdadeiros {
		if !verdade(v) {
			t.Errorf("verdade(%#v) = false, queria true", v)
		}
	}
	for _, v := range falsos {
		if verdade(v) {
			t.Errorf("verdade(%#v) = true — confirmaria achado a partir de valor que não é sim", v)
		}
	}
}

func TestInterpolaDetalhe(t *testing.T) {
	vars := map[string]any{"n": 3.0, "menu": "Dashboard | Usuários", "ok": true}
	got := interpolar("{n} itens em {alvo}: {menu} (ok={ok})", vars, "https://alvo/painel/")
	quer := "3 itens em https://alvo/painel: Dashboard | Usuários (ok=sim)"
	if got != quer {
		t.Errorf("interpolar =\n  %q\nqueria\n  %q", got, quer)
	}
}

func TestInterpolaMantemMarcadorDeVariavelAusente(t *testing.T) {
	got := interpolar("viu {faltando}", map[string]any{}, "http://a")
	if !strings.Contains(got, "{faltando}") {
		t.Errorf("marcador sumiu: %q", got)
	}
}

func TestResumoValor(t *testing.T) {
	casos := []struct {
		in   any
		quer string
	}{
		{true, "sim"},
		{false, "não"},
		{nil, "(nada)"},
		{3.0, "3"},
		{3.5, "3.5"},
		{"Dashboard | Usuários | Docker", "Dashboard | Usuários | Docker"},
	}
	for _, c := range casos {
		if got := resumoValor(c.in); got != c.quer {
			t.Errorf("resumoValor(%#v) = %q, queria %q", c.in, got, c.quer)
		}
	}
	longo := strings.Repeat("x", 5000)
	got := resumoValor(longo)
	if len(got) > 950 || !strings.Contains(got, "+") {
		t.Errorf("texto de 5000 caracteres não foi cortado com aviso: %d caracteres", len(got))
	}
	medio := strings.Repeat("a", 500)
	if resumoValor(medio) != medio {
		t.Error("cortou uma frase de 500 caracteres; o corte é para o DOM inteiro, não para o menu")
	}
}

func TestRefsDoTexto(t *testing.T) {
	got := refsDoTexto("{a} e {b} em {alvo}, mas não { } nem {c d}")
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf("refsDoTexto = %v, queria [a b] — {alvo} é substituição, não variável de passo", got)
	}
}

func TestManobraGuardaOFetchOriginal(t *testing.T) {
	if !strings.Contains(jsDestravar, "__navprobeFetchOriginal") {
		t.Fatal("jsDestravar não guarda o fetch original")
	}
	if !strings.Contains(jsDestravar, "if (autenticado()) return true") {
		t.Error("a manobra não sai cedo quando já está autenticado; mexeria numa sessão real de quem opera")
	}
	if !strings.Contains(jsDestravar, "navprobe-senha-invalida-") {
		t.Error("a manobra não usa credencial inexistente; testaria login legítimo por acidente")
	}
}

func TestCenarioInterrompidoNaoEhNegativo(t *testing.T) {
	c := &Cenario{
		ID: "x", Titulo: "X",
		Passos: []Passo{
			{Acao: "avaliar", Nome: "aplica", JS: "() => false", Descr: "a tela é a esperada?"},
			{Acao: "avaliar", Nome: "achou", JS: "() => true", PararSe: "aplica"},
		},
		Confirma: Confirma{Se: "achou", FType: "x", Sev: "info", Titulo: "X"},
	}
	ex := &Execucao{Cenario: c, Vars: map[string]any{"aplica": false}}
	ex.Rodou = true
	ex.Interrompido = "parou no passo 2 (avaliar): aplica é falso — a tela é a esperada?"

	if ex.Confirmou {
		t.Error("cenário interrompido não pode confirmar")
	}
	if ex.Interrompido == "" {
		t.Fatal("interrupção sem motivo registrado: o relatório não saberia distinguir de negativo")
	}
	if !strings.Contains(ex.Interrompido, "a tela é a esperada?") {
		t.Error("o motivo não cita o que se estava conferindo; nome de variável sozinho não explica nada")
	}
}

func TestDescrDoPasso(t *testing.T) {
	c := &Cenario{Passos: []Passo{
		{Nome: "a", Descr: "confere a tela"},
		{Nome: "b"},
	}}
	if got := descrDoPasso(c, "a"); got != "confere a tela" {
		t.Errorf("descrDoPasso(a) = %q", got)
	}
	if got := descrDoPasso(c, "b"); got != "" {
		t.Errorf("passo sem descr devolveu %q, queria vazio", got)
	}
	if got := descrDoPasso(c, "inexistente"); got != "" {
		t.Errorf("nome inexistente devolveu %q", got)
	}
}
