package scope

import (
	"strings"
	"testing"
)

func TestAddExactHost_ExactOnlyNoWildcard(t *testing.T) {
	s := Parse([]string{"172.16.1.169"})
	if got := s.AddExactHost("admin.orbita.hc"); got != "admin.orbita.hc" {
		t.Fatalf("AddExactHost devolveu %q", got)
	}
	if !s.InScope("admin.orbita.hc") {
		t.Fatalf("o host exato deveria estar no escopo")
	}
	for _, sub := range []string{"x.admin.orbita.hc", "a.b.admin.orbita.hc"} {
		if s.InScope(sub) {
			t.Fatalf("subdomínio %q NÃO deveria herdar escopo de um host exato", sub)
		}
	}
}

func TestAddExactHost_RejectsIPCIDRPort(t *testing.T) {
	s := Parse([]string{"172.16.1.169"})
	for _, bad := range []string{"169.254.169.254", "10.0.0.0/8", "host:8080", "::1", "2130706433 ", "a/b"} {
		if got := s.AddExactHost(bad); got != "" {
			t.Errorf("AddExactHost(%q) deveria recusar, devolveu %q", bad, got)
		}
	}
	for _, h := range []string{"169.254.169.254", "10.0.0.1"} {
		if s.InScope(h) {
			t.Errorf("AddExactHost autorizou IP indevidamente: %q", h)
		}
	}
}

func TestValidVhostName(t *testing.T) {
	ok := []string{"admin.orbita.hc", "orbita.hc", "a-b.example.com", "x.dev", "srm.internal", "api.admin.orbita.hc"}
	for _, h := range ok {
		if !ValidVhostName(h) {
			t.Errorf("%q deveria ser nome de vhost válido", h)
		}
	}
	bad := []string{
		"", " ", "grafana", "com",
		"2130706433", "0x7f000001", "127.1", "1.2.3.4", "169.254.169.254",
		"10.0.0.0/8", "::1", "[::1]", "host:80", "a b", "evil`whoami`", "x$IFS",
		"-bad.com", "bad-.com", "a..b", "http://x.com", "x.com/path",
		strings.Repeat("a", 64) + ".com", strings.Repeat("a.", 130) + "b",
	}
	for _, h := range bad {
		if ValidVhostName(h) {
			t.Errorf("%q NÃO deveria ser nome de vhost válido", h)
		}
	}
}

func TestClone_IsolatesMutations(t *testing.T) {
	s := Parse([]string{"172.16.1.169", "10.0.0.0/24", "orbita.hc"})
	s.Deny("gw.interno")
	c := s.Clone()

	if !c.InScope("172.16.1.169") || !c.InScope("10.0.0.42") || !c.InScope("api.orbita.hc") {
		t.Fatalf("clone deveria preservar hosts/cidrs/domínios do original")
	}
	if c.InScope("gw.interno") {
		t.Fatalf("clone deveria preservar o denied do original")
	}

	c.AddExactHost("novo.lab")
	if !c.InScope("novo.lab") {
		t.Fatalf("o host adicionado deveria valer no clone")
	}
	if s.InScope("novo.lab") {
		t.Fatalf("a mutação no clone NÃO deveria afetar o escopo original (vazamento entre tarefas)")
	}
}
