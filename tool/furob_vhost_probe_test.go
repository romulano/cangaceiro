package tool

import (
	"testing"

	"cangaceiro/scope"
)

func TestAutoVhost_LineLevelDelRevokesWholeLine(t *testing.T) {
	sc := scope.Parse([]string{"10.0.0.5"})
	h := &HostsCtfHost{
		Scope:     func() *scope.Scope { return sc },
		AutoScope: func() bool { return true },
	}

	added := h.applyAutoScope("10.0.0.5", []string{"a-ok.zip", "b-evil.zip"})
	t.Logf("add auto-vhost -> escopo: %v", added)
	if !sc.InScope("a-ok.zip") || !sc.InScope("b-evil.zip") {
		t.Fatalf("ambos vhosts deveriam entrar no escopo (ValidVhostName aceita .zip)")
	}

	revoked := h.revokeAutoScope([]string{"a-ok.zip"})
	t.Logf("del a-ok.zip -> revogado do escopo (linha inteira): %v", revoked)

	if sc.InScope("a-ok.zip") {
		t.Fatalf("a-ok.zip deveria ter saido do escopo")
	}
	if sc.InScope("b-evil.zip") {
		t.Fatalf("b-evil.zip (irmão de linha) tinha de sair do escopo junto — sem pin resolveria por DNS externo (exfil)")
	}
	if len(revoked) != 2 {
		t.Fatalf("o del da linha deveria revogar os DOIS nomes; got=%v", revoked)
	}
}
