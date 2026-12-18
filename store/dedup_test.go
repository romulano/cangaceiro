package store

import "testing"

func TestSaveFactDedup(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	id1 := s.SaveFact(Fact{TaskID: "t1", Target: "172.16.3.51", Summary: "A porta 80 serve IIS/ASP.NET e responde 200 em /."})
	id2 := s.SaveFact(Fact{TaskID: "t1", Target: "172.16.3.51", Summary: "A porta 80 serve IIS / ASP.NET; e responde 200 em / !"})
	if id2 != id1 {
		t.Errorf("fato quase idêntico do mesmo alvo deveria fundir em #%d, veio #%d", id1, id2)
	}
	if n := len(s.FactsFor("t1")); n != 1 {
		t.Fatalf("esperava 1 fato após dedup, veio %d", n)
	}

	id3 := s.SaveFact(Fact{TaskID: "t1", Target: "172.16.3.52", Summary: "A porta 80 serve IIS/ASP.NET e responde 200 em /."})
	if id3 == id1 {
		t.Errorf("alvo diferente não deveria fundir")
	}
	id4 := s.SaveFact(Fact{TaskID: "t1", Target: "172.16.3.51", Summary: "O endpoint /login aceita array no campo senha (type juggling)."})
	if id4 == id1 {
		t.Errorf("fato distinto do mesmo alvo não deveria fundir")
	}
	id6 := s.SaveFact(Fact{TaskID: "t1", Target: "172.16.3.51", Summary: "A porta 443 serve IIS/ASP.NET e responde 200 em /."})
	if id6 == id1 {
		t.Errorf("porta diferente (80 vs 443) não deveria fundir — a guarda numérica falhou")
	}
	id5 := s.SaveFact(Fact{TaskID: "t2", Target: "172.16.3.51", Summary: "A porta 80 serve IIS/ASP.NET e responde 200 em /."})
	if id5 == id1 {
		t.Errorf("mesma observação em outra tarefa não deveria fundir")
	}
	if n := len(s.FactsFor("t1")); n != 4 {
		t.Fatalf("esperava 4 fatos na t1, veio %d", n)
	}
}

func TestSaveFindingDedup(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	id1 := s.SaveFinding(Finding{TaskID: "t1", Target: "172.16.3.51", Severity: "critical", Title: "RCE pré-autenticação (CVE-2026-142748)"})
	id2 := s.SaveFinding(Finding{TaskID: "t1", Target: "172.16.3.51", Severity: "critical", Title: "RCE pré-autenticação — CVE-2026-142748"})
	if id2 != id1 {
		t.Errorf("mesmo achado reconfirmado deveria fundir em #%d, veio #%d", id1, id2)
	}
	if n := len(s.FindingsFor("t1")); n != 1 {
		t.Fatalf("esperava 1 achado após dedup, veio %d", n)
	}
	id3 := s.SaveFinding(Finding{TaskID: "t1", Target: "172.16.3.51", Severity: "high", Title: "IDOR em /api/users/{id}"})
	if id3 == id1 {
		t.Errorf("achado distinto não deveria fundir")
	}
	if n := len(s.FindingsFor("t1")); n != 2 {
		t.Fatalf("esperava 2 achados, veio %d", n)
	}
}

func TestSaveFindingDedupRephrased(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	a1 := s.SaveFinding(Finding{TaskID: "t1", Target: "http://portal.orbita.hc/signup", Severity: "info", Title: "Cadastro de nova conta possível via POST /signup"})
	a2 := s.SaveFinding(Finding{TaskID: "t1", Target: "http://portal.orbita.hc/signup", Severity: "info", Title: "Cadastro de nova conta funcional via POST /signup"})
	if a2 != a1 {
		t.Errorf("signup reescrito deveria fundir em #%d, veio #%d", a1, a2)
	}

	l1 := s.SaveFinding(Finding{TaskID: "t1", Target: "http://portal.orbita.hc/login", Severity: "medium", Title: "Login no portal produz sessão válida e acesso autenticado"})
	l2 := s.SaveFinding(Finding{TaskID: "t1", Target: "http://portal.orbita.hc/login", Severity: "info", Title: "Login com conta cadastrada produz sessão válida e acesso autenticado"})
	if l2 != l1 {
		t.Errorf("login reescrito deveria fundir em #%d, veio #%d", l1, l2)
	}

	ssrf := []Finding{
		{Title: "SSRF server-side via /api/preview com bypass de allowlist de IP (notação decimal/parcial)", Target: "http://portal.orbita.hc/api/preview (Host: portal.orbita.hc)"},
		{Title: "SSRF com bypass de allowlist de IP (decimal/parcial) no /api/preview", Target: "http://portal.orbita.hc/api/preview"},
		{Title: "SSRF via /api/preview com bypass de allowlist de IP (decimal/parcial)", Target: "http://portal.orbita.hc/api/preview (POST, body JSON, cookie connect.sid)"},
		{Title: "SSRF em /api/preview com bypass de allowlist de rede (representação numérica de IP)", Target: "http://portal.orbita.hc/api/preview"},
	}
	var first int64
	for i, f := range ssrf {
		f.TaskID = "t1"
		f.Severity = "high"
		id := s.SaveFinding(f)
		if i == 0 {
			first = id
		} else if id != first {
			t.Errorf("SSRF variação %d deveria fundir em #%d, veio #%d", i, first, id)
		}
	}

	x := s.SaveFinding(Finding{TaskID: "t1", Target: "http://portal.orbita.hc/search", Severity: "high", Title: "XSS refletido em /search via parâmetro q"})
	q := s.SaveFinding(Finding{TaskID: "t1", Target: "http://portal.orbita.hc/search", Severity: "high", Title: "SQLi em /search via parâmetro q"})
	if q == x {
		t.Errorf("XSS e SQLi no mesmo endpoint não deveriam fundir")
	}

	if n := len(s.FindingsFor("t1")); n != 5 {
		t.Fatalf("esperava 5 achados após dedup, veio %d", n)
	}
}
