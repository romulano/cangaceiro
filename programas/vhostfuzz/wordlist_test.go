package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadWordsUneEDeduplica(t *testing.T) {
	d := t.TempDir()
	escrever := func(nome, txt string) string {
		p := filepath.Join(d, nome)
		if err := os.WriteFile(p, []byte(txt), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	got := loadWords([]string{
		escrever("a.txt", "www\nmail\n"),
		escrever("b.txt", "# comentário\nmail\ntelemetry\n"),
		escrever("c.txt", "telemetry\ndev\n"),
	})
	quer := []string{"www", "mail", "telemetry", "dev"}
	if len(got) != len(quer) {
		t.Fatalf("veio %v; queria %v", got, quer)
	}
	for i := range quer {
		if got[i] != quer[i] {
			t.Errorf("posição %d: %q, queria %q", i, got[i], quer[i])
		}
	}
}
