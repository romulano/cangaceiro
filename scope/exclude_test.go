package scope

import "testing"

func TestExcludeExactIPInsideAllowedCIDR(t *testing.T) {
	s := Parse([]string{"10.0.0.0/24"})
	if !s.InScope("10.0.0.5") {
		t.Fatal("10.0.0.5 deveria estar no escopo antes da exclusão")
	}
	s.Exclude("10.0.0.1")
	if s.InScope("10.0.0.1") {
		t.Error("10.0.0.1 excluído deveria estar FORA do escopo")
	}
	if !s.InScope("10.0.0.5") {
		t.Error("10.0.0.5 (não excluído) deveria continuar no escopo")
	}
}

func TestExcludeSubdomainOfAllowedDomain(t *testing.T) {
	s := Parse([]string{"example.com"})
	if !s.InScope("admin.example.com") {
		t.Fatal("admin.example.com deveria casar o domínio autorizado")
	}
	s.Exclude("admin.example.com")
	if s.InScope("admin.example.com") {
		t.Error("admin.example.com excluído deveria estar FORA")
	}
	if !s.InScope("www.example.com") {
		t.Error("www.example.com deveria continuar no escopo")
	}
}

func TestExcludeWholeSubdomainTree(t *testing.T) {
	s := Parse([]string{"example.com"})
	s.Exclude("internal.example.com")
	if s.InScope("db.internal.example.com") {
		t.Error("subdomínio de um domínio excluído deveria estar FORA")
	}
	if s.InScope("internal.example.com") {
		t.Error("o próprio domínio excluído deveria estar FORA")
	}
}

func TestExcludeCIDRInsideAllowed(t *testing.T) {
	s := Parse([]string{"10.0.0.0/16"})
	s.Exclude("10.0.5.0/24")
	if s.InScope("10.0.5.9") {
		t.Error("IP dentro da faixa excluída deveria estar FORA")
	}
	if !s.InScope("10.0.6.9") {
		t.Error("IP fora da faixa excluída deveria continuar no escopo")
	}
}

func TestExcludeSurvivesClone(t *testing.T) {
	s := Parse([]string{"10.0.0.0/24"})
	s.Exclude("10.0.0.1")
	cp := s.Clone()
	if cp.InScope("10.0.0.1") {
		t.Error("a exclusão deveria sobreviver ao Clone")
	}
	cp.Exclude("10.0.0.2")
	if s.InScope("10.0.0.2") == false {
		t.Error("exclusão no clone não deveria vazar para o original")
	}
}
