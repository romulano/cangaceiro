package guard

import (
	"testing"

	"cangaceiro/scope"
)

func mkGuard(allowReads bool) *Guard {
	return &Guard{
		AutoApprove:            true,
		Scope:                  scope.Parse([]string{"172.16.3.51"}),
		AllowReadFetchOffScope: allowReads,
		NetworkTools:           DefaultNetworkTools(),
	}
}

func TestEtcHostsNotScopeGated(t *testing.T) {
	if DefaultNetworkTools()["etc_hosts"] {
		t.Fatal("etc_hosts não deve estar no conjunto de ferramentas de rede do portão")
	}
	g := mkGuard(true)
	if ok, why := g.Check("etc_hosts", `{"action":"add","ip":"172.16.3.51","hostnames":["portal.orbita.hc","admin.orbita.hc"]}`); !ok {
		t.Fatalf("etc_hosts add não deveria ser barrado pelo portão: %s", why)
	}
	if ok, why := g.Check("etc_hosts", `{"action":"del","ip":"172.16.13.31","hostnames":["orbita.hc","portal.orbita.hc"]}`); !ok {
		t.Fatalf("etc_hosts del não deveria ser barrado pelo portão: %s", why)
	}
	if ok, _ := g.Check("bash", `{"command":"curl -s http://portal.orbita.hc/"}`); ok {
		t.Fatal("bash para host fora do escopo deveria continuar barrado")
	}
}

func TestResearchReadOffScopeAllowed(t *testing.T) {
	g := mkGuard(true)
	cases := []string{
		`{"url":"https://www.vulncheck.com/blog/cve-2026-142748-nemesiis"}`,
		`{"method":"GET","url":"https://raw.githubusercontent.com/x/y/main/poc.py"}`,
		`{"method":"head","url":"https://example.org/"}`,
	}
	for _, p := range cases {
		if ok, why := g.Check("http_request", p); !ok {
			t.Fatalf("leitura fora do escopo deveria passar, barrou: %s (%s)", why, p)
		}
	}
}

func TestAttackOffScopeStillBlocked(t *testing.T) {
	g := mkGuard(true)
	if ok, _ := g.Check("http_request", `{"method":"POST","url":"https://www.vulncheck.com/x"}`); ok {
		t.Fatal("POST fora do escopo deveria ser barrado (não é leitura)")
	}
	if ok, _ := g.Check("bash", `{"command":"curl -s https://raw.githubusercontent.com/x/y/main/poc.py"}`); ok {
		t.Fatal("bash para host fora do escopo deveria ser barrado")
	}
	if ok, _ := g.Check("browser", `{"url":"https://www.vulncheck.com/"}`); ok {
		t.Fatal("browser para host fora do escopo deveria ser barrado")
	}
}

func TestInScopeAlwaysAllowed(t *testing.T) {
	g := mkGuard(true)
	for _, p := range []string{
		`{"method":"GET","url":"http://172.16.3.51/"}`,
		`{"method":"POST","url":"http://172.16.3.51/(S(x))/default.aspx"}`,
	} {
		if ok, why := g.Check("http_request", p); !ok {
			t.Fatalf("alvo em escopo deveria passar, barrou: %s (%s)", why, p)
		}
	}
	if ok, why := g.Check("bash", `{"command":"curl -s http://172.16.3.51/"}`); !ok {
		t.Fatalf("bash contra o alvo em escopo deveria passar: %s", why)
	}
}

func TestReadsLockedWhenDisabled(t *testing.T) {
	g := mkGuard(false)
	if ok, _ := g.Check("http_request", `{"url":"https://www.vulncheck.com/"}`); ok {
		t.Fatal("com AllowReadFetchOffScope=false, GET fora do escopo deve ser barrado")
	}
}
