package main

import (
	"path/filepath"
	"testing"

	"cangaceiro/llm"
	"cangaceiro/store"
)

func TestEscrivaoClients(t *testing.T) {
	ps, err := store.OpenProfiles(filepath.Join(t.TempDir(), "p.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	def := &llm.Client{Model: "corrente"}
	ps.Add(store.LLMProfile{Name: "geral", Model: "g", Role: "both"})
	if p, r := escrivaoClients(ps, def); p != llm.Chatter(def) || r != nil {
		t.Fatal("sem perfil escrivao, quem escreve é a corrente")
	}
	ps.Add(store.LLMProfile{Name: "esc", Model: "dedicada", Role: "Escrivão"})
	p, r := escrivaoClients(ps, def)
	if c, ok := p.(*llm.Client); !ok || c.Model != "dedicada" || r != llm.Chatter(def) {
		t.Fatalf("perfil dedicado com a corrente de reserva; veio %+v", p)
	}
	// Papel exclusivo: o escrivão não vira planejador nem worker.
	if c, ok := workerChatterForTask(ps, false, nil).(*llm.Client); !ok || c.Model != "g" {
		t.Fatal("o perfil do escrivão não pode atender worker")
	}
}
