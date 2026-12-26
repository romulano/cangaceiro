package scope

import "testing"

func classifyOut(scopeHost, cmd string) []string {
	s := Parse([]string{scopeHost})
	_, out := s.ClassifyTargets("bash", bashPv(cmd))
	return out
}

// Caso REPORTADO: email numa atribuição shell; alvo real em-escopo via $var.
func TestEmailDomain_InAssignment_NotTarget(t *testing.T) {
	cmd := `E='xo39zxs4szf2avhg@maildrop.cc'; for T in "$(printf %s "$E" | md5sum | cut -d' ' -f1)" "$E"; do ` +
		`curl -s "https://brazilianhotwife.com/wp-json/meuvip/v1/verifica-codigo?email=$E&codigo=123456&token=$T"; done`
	if out := classifyOut("brazilianhotwife.com", cmd); len(out) > 0 {
		t.Fatalf("domínio de email em atribuição não é alvo; out=%v", out)
	}
}

// Variante: email LITERAL na query do curl (sem variável).
func TestEmailDomain_LiteralInURLQuery_NotTarget(t *testing.T) {
	cmd := `curl -s "https://brazilianhotwife.com/wp-json/x?email=foo@maildrop.cc&codigo=1"`
	if out := classifyOut("brazilianhotwife.com", cmd); len(out) > 0 {
		t.Fatalf("domínio na query da URL não é alvo; out=%v", out)
	}
}

// Variante: domínio em valor de parâmetro na query (open-redirect style).
func TestDomain_InURLQueryParam_NotTarget(t *testing.T) {
	cmd := `curl -s "https://brazilianhotwife.com/go?next=evil.example.com"`
	if out := classifyOut("brazilianhotwife.com", cmd); len(out) > 0 {
		t.Fatalf("domínio em valor de query não é alvo; out=%v", out)
	}
}

// CONTRA-PROVA: userinfo@host REAL fora do escopo TEM que barrar.
func TestUserinfoHost_RealTarget_StillBlocked(t *testing.T) {
	out := classifyOut("brazilianhotwife.com", `curl -s admin@evil.example.com/`)
	found := false
	for _, h := range out {
		if h == "evil.example.com" {
			found = true
		}
	}
	if !found {
		t.Fatalf("userinfo@host real fora do escopo deve barrar; out=%v", out)
	}
}

// CONTRA-PROVA: segundo alvo fora do escopo (URL separada) continua barrando.
func TestSecondURL_OutOfScope_StillBlocked(t *testing.T) {
	out := classifyOut("brazilianhotwife.com", `curl -s https://brazilianhotwife.com/a ; curl -s https://evil.example.com/b`)
	found := false
	for _, h := range out {
		if h == "evil.example.com" {
			found = true
		}
	}
	if !found {
		t.Fatalf("segunda URL fora do escopo deve barrar; out=%v", out)
	}
}
