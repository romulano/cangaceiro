package store

import (
	"fmt"
	"strings"
	"testing"
)

// TestAppendCaseDedupJaccard: casos quase idênticos (não só substring exata) colapsam
// por similaridade de tokens (Jaccard), para a seção "Casos já testados" não acumular
// variações redundantes do mesmo caso.
func TestAppendCaseDedupJaccard(t *testing.T) {
	db := openTestDB(t, t.TempDir())
	defer db.Close()
	ks, _ := OpenKnowledge(db, "")
	k := ks.Add(Knowledge{Title: "X", Technique: "faz", Enabled: true})

	ks.AppendCase(k.ID, "payload alpha beta gamma delta")
	// 5 de 6 tokens em comum → Jaccard 0.83 ≥ 0.8: tratado como o mesmo caso.
	got, _ := ks.AppendCase(k.ID, "payload alpha beta gamma delta epsilon")
	if _, casos := splitCasos(got.Technique); len(casos) != 1 {
		t.Fatalf("Jaccard devia deduplicar o caso quase igual; casos = %v", casos)
	}
	// um caso de fato diferente entra normalmente.
	got, _ = ks.AppendCase(k.ID, "tecnica completamente distinta outro vetor")
	if _, casos := splitCasos(got.Technique); len(casos) != 2 {
		t.Fatalf("caso distinto devia entrar; casos = %v", casos)
	}
}

// TestAppendCaseTeto: a seção nunca passa de maxCasosPorTecnica, mantém os mais recentes
// e preserva o cabeçalho (1ª linha é a única que o worker recebe no hint automático).
func TestAppendCaseTeto(t *testing.T) {
	db := openTestDB(t, t.TempDir())
	defer db.Close()
	ks, _ := OpenKnowledge(db, "")
	k := ks.Add(Knowledge{Title: "X", Technique: "cabeca", Enabled: true})

	var got Knowledge
	total := maxCasosPorTecnica + 6
	for i := 0; i < total; i++ {
		got, _ = ks.AppendCase(k.ID, fmt.Sprintf("casodistinto%02d", i))
	}
	head, casos := splitCasos(got.Technique)
	if head != "cabeca" {
		t.Fatalf("cabeçalho perdido: %q", head)
	}
	if len(casos) != maxCasosPorTecnica {
		t.Fatalf("teto de %d casos, tenho %d: %v", maxCasosPorTecnica, len(casos), casos)
	}
	if casos[len(casos)-1] != fmt.Sprintf("casodistinto%02d", total-1) {
		t.Fatalf("o caso mais recente devia estar preservado: %v", casos)
	}
	if strings.Contains(got.Technique, "casodistinto00") {
		t.Fatalf("o caso mais antigo devia ter saído pela janela do teto: %v", casos)
	}
}
