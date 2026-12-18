package main

import (
	"os"
	"path/filepath"
	"testing"
)

func arq(t *testing.T, dir, nome, conteudo string) string {
	t.Helper()
	p := filepath.Join(dir, nome)
	if err := os.WriteFile(p, []byte(conteudo), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMesmaKeywordUneEDeduplica(t *testing.T) {
	d := t.TempDir()
	w := &wordlist{keyword: "FUZZ", paths: []string{
		arq(t, d, "a.txt", "admin\nlogin\n"),
		arq(t, d, "b.txt", "login\napi\n"),
		arq(t, d, "c.txt", "api\ntelemetry\n"),
	}}
	loadWords(w, true)
	quer := []string{"admin", "login", "api", "telemetry"}
	if len(w.words) != len(quer) {
		t.Fatalf("veio %v; queria %v", w.words, quer)
	}
	for i, s := range quer {
		if w.words[i] != s {
			t.Errorf("posição %d: %q, queria %q (a ordem das listas tem de ser preservada)", i, w.words[i], s)
		}
	}
}

func TestKeywordsDiferentesViramDimensoes(t *testing.T) {
	d := t.TempDir()
	o := &options{mode: "clusterbomb", wordlists: []wordlist{
		{keyword: "FUZZ", paths: []string{arq(t, d, "u.txt", "a\nb\n")}},
		{keyword: "W2", paths: []string{arq(t, d, "p.txt", "1\n2\n3\n")}},
	}}
	for i := range o.wordlists {
		loadWords(&o.wordlists[i], true)
	}
	if got := len(buildPayloads(o)); got != 6 {
		t.Errorf("buildPayloads devolveu %d; queria 6 (2x3)", got)
	}
}
