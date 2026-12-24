package main

import (
	"testing"

	"cangaceiro/store"
)

func ids(ps []store.LLMProfile) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.ID
	}
	return out
}

func TestOrderPoolByRole(t *testing.T) {
	pool := []store.LLMProfile{
		{ID: "geral", Role: "both"},
		{ID: "worker-barato", Role: "worker"},
		{ID: "vazio", Role: ""},
	}
	got := ids(orderPoolByRole(pool, "worker"))
	if got[0] != "worker-barato" {
		t.Fatalf("worker exato deveria ser pool[0]; veio %v", got)
	}
	// Ordem relativa dos demais preservada (estável).
	if got[1] != "geral" || got[2] != "vazio" {
		t.Fatalf("ordem dos demais não preservada: %v", got)
	}
}

func TestOrderPoolByRoleSemExato(t *testing.T) {
	pool := []store.LLMProfile{
		{ID: "a", Role: "both"},
		{ID: "b", Role: ""},
	}
	got := ids(orderPoolByRole(pool, "worker"))
	if got[0] != "a" || got[1] != "b" {
		t.Fatalf("sem papel exato, mantém a ordem: %v", got)
	}
}
