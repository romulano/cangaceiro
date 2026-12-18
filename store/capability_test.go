package store

import "testing"

func TestCapabilitySaveDedupeAndPurge(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.SetCurrentTask("task-a")
	id1 := s.SaveCapability(Capability{Kind: "xss", Target: "http://x/p", Summary: "executo JS como o bot"})
	id2 := s.SaveCapability(Capability{Kind: "xss", Target: "http://x/p", Summary: "executo JS como o bot"}) // dup
	if id1 != id2 {
		t.Fatalf("dedupe falhou: %d != %d", id1, id2)
	}
	s.SaveCapability(Capability{Kind: "sqli", Target: "db", Summary: "leio a tabela secret_key"})
	if n := len(s.CapabilitiesFor("task-a")); n != 2 {
		t.Fatalf("esperava 2 capacidades, veio %d", n)
	}
	// outra tarefa não enxerga
	s.SetCurrentTask("task-b")
	if n := len(s.CapabilitiesFor("task-b")); n != 0 {
		t.Fatalf("task-b deveria ter 0, veio %d", n)
	}
	// persistência: reabrir e conferir
	s.Close()
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(s2.CapabilitiesFor("task-a")); n != 2 {
		t.Fatalf("após reabrir, esperava 2, veio %d", n)
	}
	// purge remove só as da tarefa
	s2.PurgeTask("task-a")
	if n := len(s2.CapabilitiesFor("task-a")); n != 0 {
		t.Fatalf("após purge, esperava 0, veio %d", n)
	}
}

func TestClassifyCapabilityKind(t *testing.T) {
	cases := map[string]string{
		"XSS armazenado executa JS no bot":        "xss",
		"SQL injection no parâmetro sort":         "sqli",
		"RCE pré-auth via deserialização":         "rce",
		"SSRF alcança o serviço interno":          "ssrf",
		"IDOR/BOLA expõe conta de outro usuário":  "authz-bypass",
		"Forja de token JWT com segredo fraco":    "token-forge",
		"Path traversal lê arquivo arbitrário":    "lfi",
		"Porta 8080 aberta rodando nginx (recon)": "", // recon não é primitiva encadeável
	}
	for text, want := range cases {
		if got := ClassifyCapabilityKind(text); got != want {
			t.Errorf("ClassifyCapabilityKind(%q) = %q, quer %q", text, got, want)
		}
	}
}
