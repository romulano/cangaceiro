package store

import (
	"path/filepath"
	"testing"
)

func TestAssetDedupAndPersist(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	id1, created1 := s.AddAsset(Asset{Type: "host", Value: "10.0.0.5"})
	if !created1 {
		t.Error("primeiro host deveria ser criado")
	}
	id2, created2 := s.AddAsset(Asset{Type: "service", Value: "10.0.0.5:80/tcp", Parent: "10.0.0.5", Meta: map[string]string{"server": "nginx"}})
	if !created2 || id2 == id1 {
		t.Error("serviço deveria ser um ativo novo")
	}
	id3, created3 := s.AddAsset(Asset{Type: "host", Value: "10.0.0.5", Meta: map[string]string{"os": "linux"}})
	if created3 || id3 != id1 {
		t.Errorf("host repetido deveria mesclar no #%d, veio #%d created=%v", id1, id3, created3)
	}
	if len(s.Assets()) != 2 {
		t.Fatalf("esperava 2 ativos, veio %d", len(s.Assets()))
	}
	s.Close()

	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	assets := s2.Assets()
	if len(assets) != 2 {
		t.Fatalf("após reabrir esperava 2 ativos, veio %d", len(assets))
	}
	var host Asset
	for _, a := range assets {
		if a.Type == "host" {
			host = a
		}
	}
	if host.Meta["os"] != "linux" {
		t.Errorf("meta mesclada não persistiu: %+v", host.Meta)
	}
	_ = filepath.Join
}

func TestPerTaskIsolation(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}

	s.SetCurrentTask("A")
	s.SaveFinding(Finding{Title: "SQLi", Severity: "high", Target: "a.local"})
	s.SaveFact(Fact{Summary: "porta 80", Target: "a.local"})
	s.AddAsset(Asset{Type: "host", Value: "10.0.0.9"})
	s.SaveTraffic(Traffic{Method: "GET", URL: "http://a.local/", Host: "a.local"})

	s.SetCurrentTask("B")
	s.SaveFinding(Finding{Title: "XSS", Severity: "medium", Target: "b.local"})
	s.AddAsset(Asset{Type: "host", Value: "10.0.0.9"})
	s.SaveTraffic(Traffic{Method: "POST", URL: "http://b.local/", Host: "b.local"})
	s.SetCurrentTask("")

	fa := s.FindingsFor("A")
	if len(fa) != 1 || fa[0].Title != "SQLi" || fa[0].TaskID != "A" {
		t.Fatalf("FindingsFor(A) deveria ter só o SQLi carimbado em A, veio %+v", fa)
	}
	if fb := s.FindingsFor("B"); len(fb) != 1 || fb[0].Title != "XSS" {
		t.Fatalf("FindingsFor(B) deveria ter só o XSS, veio %+v", fb)
	}
	if len(s.Findings()) != 2 {
		t.Fatalf("Findings() global deveria ter 2, veio %d", len(s.Findings()))
	}
	if len(s.FactsFor("A")) != 1 || len(s.FactsFor("B")) != 0 {
		t.Fatalf("fatos não isolados: A=%d B=%d", len(s.FactsFor("A")), len(s.FactsFor("B")))
	}
	if len(s.SearchTrafficFor("A", "", "", 50)) != 1 || len(s.SearchTrafficFor("B", "", "", 50)) != 1 {
		t.Fatalf("tráfego não isolado")
	}
	if len(s.AssetsFor("A")) != 1 || len(s.AssetsFor("B")) != 1 {
		t.Fatalf("ativo não isolado por tarefa: A=%d B=%d", len(s.AssetsFor("A")), len(s.AssetsFor("B")))
	}
	if len(s.Assets()) != 2 {
		t.Fatalf("o mesmo host em 2 tarefas deveria dar 2 ativos globais, veio %d", len(s.Assets()))
	}
	s.Close()

	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if len(s2.FindingsFor("A")) != 1 || len(s2.FindingsFor("B")) != 1 {
		t.Fatalf("após reabrir, achados não isolados: A=%d B=%d", len(s2.FindingsFor("A")), len(s2.FindingsFor("B")))
	}
	if len(s2.AssetsFor("A")) != 1 || len(s2.AssetsFor("B")) != 1 || len(s2.Assets()) != 2 {
		t.Fatalf("após reabrir, ativos não isolados: A=%d B=%d total=%d", len(s2.AssetsFor("A")), len(s2.AssetsFor("B")), len(s2.Assets()))
	}
}

func TestGetTrafficForIsolation(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetCurrentTask("A")
	idA := s.SaveTraffic(Traffic{Method: "GET", URL: "http://a/", Host: "a"})
	s.SetCurrentTask("B")
	idB := s.SaveTraffic(Traffic{Method: "GET", URL: "http://b/", Host: "b"})
	s.SetCurrentTask("")

	if _, ok := s.GetTrafficFor("A", idA); !ok {
		t.Error("A deveria ler a própria transação")
	}
	if _, ok := s.GetTrafficFor("B", idA); ok {
		t.Error("IDOR: B NÃO deveria ler a transação da tarefa A pelo id")
	}
	if _, ok := s.GetTrafficFor("A", idB); ok {
		t.Error("IDOR: A NÃO deveria ler a transação da tarefa B pelo id")
	}
	if _, ok := s.GetTraffic(idA); !ok {
		t.Error("visão global deveria ler qualquer transação por id")
	}
}

func TestPurgeTask(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.SetCurrentTask("A")
	s.SaveFinding(Finding{Title: "fA"})
	s.SaveFact(Fact{Summary: "ftA"})
	s.AddAsset(Asset{Type: "host", Value: "10.0.0.1"})
	s.SaveTraffic(Traffic{Method: "GET", URL: "http://a/", Host: "a"})
	s.SetCurrentTask("B")
	s.SaveFinding(Finding{Title: "fB"})
	s.AddAsset(Asset{Type: "host", Value: "10.0.0.2"})
	s.SetCurrentTask("")

	s.PurgeTask("A")
	if n := len(s.FindingsFor("A")); n != 0 {
		t.Fatalf("após purgar A, achados de A = %d (esperava 0)", n)
	}
	if len(s.FactsFor("A")) != 0 || len(s.AssetsFor("A")) != 0 || len(s.SearchTrafficFor("A", "", "", 50)) != 0 {
		t.Fatalf("purga de A deixou resíduo")
	}
	if len(s.FindingsFor("B")) != 1 || len(s.AssetsFor("B")) != 1 {
		t.Fatalf("purga de A afetou B: findings=%d assets=%d", len(s.FindingsFor("B")), len(s.AssetsFor("B")))
	}
	s.SetCurrentTask("A")
	if _, created := s.AddAsset(Asset{Type: "host", Value: "10.0.0.1"}); !created {
		t.Error("após purgar A, re-adicionar o host deveria criar (chave liberada)")
	}
	s.Close()

	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if len(s2.FindingsFor("B")) != 1 {
		t.Fatalf("após reabrir, B deveria manter 1 achado, veio %d", len(s2.FindingsFor("B")))
	}
	if len(s2.FindingsFor("A")) != 0 {
		t.Fatalf("após reabrir, A deveria ter 0 achados (purgado), veio %d", len(s2.FindingsFor("A")))
	}
}
