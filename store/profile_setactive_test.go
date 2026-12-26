package store

import "testing"

// Regressão: SetActive com id inexistente NÃO pode zerar o perfil ativo atual.
// Antes, a varredura desativava todos e só então descobria que não havia quem
// ativar, deixando o store sem perfil ativo.
func TestSetActive_IDInexistente_NaoZeraAtivo(t *testing.T) {
	ps, err := OpenProfiles(t.TempDir() + "/profiles.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	ps.Add(LLMProfile{Name: "a"})      // primeiro vira ativo
	b := ps.Add(LLMProfile{Name: "b"}) // inativo
	if !ps.SetActive(b.ID) {
		t.Fatal("SetActive(b) devia ter sucesso")
	}
	if got, ok := ps.Active(); !ok || got.ID != b.ID {
		t.Fatalf("ativo devia ser b; ok=%v got=%+v", ok, got)
	}

	if ps.SetActive("nao-existe") {
		t.Fatal("SetActive de id inexistente devia devolver false")
	}
	got, ok := ps.Active()
	if !ok || got.ID != b.ID {
		t.Fatalf("id inexistente não podia mexer no ativo; ok=%v got=%+v", ok, got)
	}
}
