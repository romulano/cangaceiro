package main

import (
	"strings"
	"testing"
)

func analistaDeTeste(t *testing.T) *Analista {
	t.Helper()
	cfg := ConfigPadrao()
	a, err := NovoAnalista(cfg, NovosTrilhos(cfg, t.TempDir(), nil), nil, NovaSaida(false))
	if err != nil {
		t.Fatal(err)
	}
	a.tarefaCfg = cfg.Tarefas["propor"]
	return a
}

func TestSemInstrucaoNadaEntraNoSistema(t *testing.T) {
	a := analistaDeTeste(t)
	if s := a.personalidade(); strings.Contains(s, "INSTRUÇÃO DO OPERADOR") {
		t.Fatal("o bloco da instrução apareceu sem instrução nenhuma")
	}
	a.ComInstrucao("   \n  ")
	if s := a.personalidade(); strings.Contains(s, "INSTRUÇÃO DO OPERADOR") {
		t.Fatal("espaço em branco virou instrução")
	}
}

func TestInstrucaoEntraNoSistemaComEnquadramento(t *testing.T) {
	a := analistaDeTeste(t)
	a.ComInstrucao("login em /admin com teste/teste123 — conta de teste")
	s := a.personalidade()
	if !strings.Contains(s, "teste/teste123") {
		t.Fatal("a instrução não chegou ao prompt de sistema")
	}
	if !strings.Contains(s, "QUEM OPERA") {
		t.Error("falta dizer que o texto veio de quem opera, não do alvo")
	}
	for _, trilho := range []string{"lista branca", "escopo", "porta 22", "destrutivo"} {
		if !strings.Contains(s, trilho) {
			t.Errorf("o bloco não lembra que %q continua valendo", trilho)
		}
	}
}

func TestJuntarSomaAsPartesVivas(t *testing.T) {
	if got := juntar("  ", "a", "", "b"); got != "a\n\nb" {
		t.Errorf("juntar = %q", got)
	}
	if got := juntar("", "   "); got != "" {
		t.Errorf("juntar sem partes vivas = %q", got)
	}
}
