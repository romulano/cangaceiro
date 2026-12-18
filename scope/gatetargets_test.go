package scope

import (
	"encoding/json"
	"testing"
)

func gateScope() *Scope {
	return Parse([]string{"172.16.12.54", "portal.orbita.hc", "orbita.hc"})
}

func bashPv(cmd string) string {
	b, _ := json.Marshal(map[string]string{"command": cmd})
	return string(b)
}

func httpPv(method, url string, headers map[string]string, body string) string {
	m := map[string]interface{}{"method": method, "url": url}
	if headers != nil {
		m["headers"] = headers
	}
	if body != "" {
		m["body"] = body
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func outTargets(s *Scope, tool, preview string) []string {
	_, out := s.ClassifyTargets(tool, preview)
	return out
}

func TestGate_HTTPRequest_SSRFBodyAllowed(t *testing.T) {
	s := gateScope()
	pv := httpPv("POST", "http://portal.orbita.hc/api/preview",
		map[string]string{"Content-Type": "application/json"},
		`{"url":"http://127.0.0.1:8090/"}`)
	if out := outTargets(s, "http_request", pv); len(out) > 0 {
		t.Fatalf("SSRF no CORPO para host em-escopo não deveria barrar; out=%v", out)
	}
}

func TestGate_HTTPRequest_DirectOutOfScopeBlocked(t *testing.T) {
	s := gateScope()
	pv := httpPv("GET", "http://evil.example.com/", nil, "")
	if out := outTargets(s, "http_request", pv); len(out) == 0 {
		t.Fatalf("conexão DIRETA fora do escopo deveria barrar")
	}
}

func TestGate_HTTPRequest_ConnectSidCookieAllowed(t *testing.T) {
	s := gateScope()
	pv := httpPv("POST", "http://portal.orbita.hc/login",
		map[string]string{"Cookie": "connect.sid=s%3AxYz.abc"}, `{"email":"a@orbita.hc"}`)
	if out := outTargets(s, "http_request", pv); len(out) > 0 {
		t.Fatalf("cookie connect.sid não deveria virar host fora do escopo; out=%v", out)
	}
}

func TestGate_Bash_CurlDataSSRFAllowed(t *testing.T) {
	s := gateScope()
	cmd := `curl -s http://portal.orbita.hc/api/preview -H 'Cookie: connect.sid=abc' --data '{"url":"http://127.0.0.1/"}'`
	if out := outTargets(s, "bash", bashPv(cmd)); len(out) > 0 {
		t.Fatalf("SSRF no --data para host em-escopo não deveria barrar; out=%v", out)
	}
}

func TestGate_Bash_CurlDirectOutOfScopeBlocked(t *testing.T) {
	s := gateScope()
	if out := outTargets(s, "bash", bashPv(`curl http://evil.example.com/`)); len(out) == 0 {
		t.Fatalf("curl direto fora do escopo deveria barrar")
	}
}

func TestGate_Bash_SSRFForLoopAllowed(t *testing.T) {
	s := gateScope()
	cmd := `for H in 'http://0:8090/' 'http://[::1]:8090/' 'http://127.0.0.1:8090/'; do ` +
		`curl -s -b cookies.txt -X POST http://portal.orbita.hc/api/preview ` +
		`-H 'Content-Type: application/json' --data "{\"url\":\"$H\"}"; done`
	if out := outTargets(s, "bash", bashPv(cmd)); len(out) > 0 {
		t.Fatalf("for-loop que só alimenta o --data (SSRF) não deveria barrar; out=%v", out)
	}
}

func TestGate_Bash_ExfilForLoopBlocked(t *testing.T) {
	s := gateScope()
	cmd := `for H in 'http://evil.example.com/' 'http://169.254.169.254/'; do curl -s "$H"; done`
	if out := outTargets(s, "bash", bashPv(cmd)); len(out) == 0 {
		t.Fatalf("for-loop que usa a variável como ALVO fora do escopo deveria barrar")
	}
}

func TestGate_Bash_HostVarPathEnumAllowed(t *testing.T) {
	s := gateScope()
	cmd := `for p in /login /register /admin; do curl -s http://portal.orbita.hc$p; done`
	if out := outTargets(s, "bash", bashPv(cmd)); len(out) > 0 {
		t.Fatalf("enumeração por path (host$p, p=/...) não deveria barrar; out=%v", out)
	}
}

func TestGate_Bash_HostVarExtendsHostBlocked(t *testing.T) {
	s := gateScope()
	cmd := `for p in .evil.example.com; do curl -s http://portal.orbita.hc$p/; done`
	if out := outTargets(s, "bash", bashPv(cmd)); len(out) == 0 {
		t.Fatalf("host$var com valor que estende o host (.evil…) deveria barrar (fail-closed)")
	}
}

func TestGate_Bash_HostVarUnknownBlocked(t *testing.T) {
	s := gateScope()
	if out := outTargets(s, "bash", bashPv(`curl -s http://portal.orbita.hc$UNKNOWN/`)); len(out) == 0 {
		t.Fatalf("host$var não-resolvível deveria barrar (fail-closed)")
	}
}

func TestGate_PlausibleHostTLD(t *testing.T) {
	notHosts := []string{"connect.sid", "json.load", "page.fill", "promise.all",
		"urllib.parse", "resp.status", "out.url", "res.send", "a.then"}
	for _, id := range notHosts {
		if plausibleHostTLD(id) {
			t.Errorf("%q NÃO deveria ser tratado como host", id)
		}
	}
	hosts := []string{"portal.orbita.hc", "orbita.hc", "evil.example.com", "foo.io", "a.net", "x.dev"}
	for _, h := range hosts {
		if !plausibleHostTLD(h) {
			t.Errorf("%q deveria ser host plausível", h)
		}
	}
}

func TestGate_HTTPRequest_InScopeTargetCounted(t *testing.T) {
	s := gateScope()
	pv := httpPv("POST", "http://portal.orbita.hc/api/preview", nil, `{"url":"http://127.0.0.1/"}`)
	in, out := s.ClassifyTargets("http_request", pv)
	if len(in) == 0 || len(out) != 0 {
		t.Fatalf("esperava destino portal.orbita.hc DENTRO e nada fora; in=%v out=%v", in, out)
	}
}

func TestGate_Bash_HostVarPureInScopeAllowed(t *testing.T) {
	s := gateScope()
	cmd := `for u in pessoa/leigo/filter usuario/filter; do for h in portal.orbita.hc; do ` +
		`curl -s -H "Authorization: Bearer $T" "http://$h/api/$u?id=769620&page=1"; done; done`
	if out := outTargets(s, "bash", bashPv(cmd)); len(out) > 0 {
		t.Fatalf("host em variável de for sobre host EM-escopo não deveria barrar; out=%v", out)
	}
}

func TestGate_Bash_HostVarPureOutOfScopeBlocked(t *testing.T) {
	s := gateScope()
	cmd := `for h in portal.orbita.hc evil.example.com; do curl -s "http://$h/api/x"; done`
	if out := outTargets(s, "bash", bashPv(cmd)); len(out) == 0 {
		t.Fatalf("host em variável que inclui alvo FORA do escopo deveria barrar")
	}
}

func TestGate_Bash_HostVarUppercaseInScopeAllowed(t *testing.T) {
	s := gateScope()
	cmd := `for H in portal.orbita.hc; do curl -s "http://$H/api/menus"; done`
	if out := outTargets(s, "bash", bashPv(cmd)); len(out) > 0 {
		t.Fatalf("variável de host MAIÚSCULA sobre host EM-escopo não deveria barrar; out=%v", out)
	}
}

func TestGate_Bash_HostPositionalParamAllowed(t *testing.T) {
	s := gateScope()
	cmd := `f(){ curl -s "http://portal.orbita.hc$1"; }; f /api/menus; f /api/perfil`
	if out := outTargets(s, "bash", bashPv(cmd)); len(out) > 0 {
		t.Fatalf("parâmetro posicional após host EM-escopo não deveria barrar; out=%v", out)
	}
}

func TestGate_Bash_HostPositionalCallSiteOutBlocked(t *testing.T) {
	s := gateScope()
	cmd := `f(){ curl -s "http://$1/x"; }; f evil.example.com`
	if out := outTargets(s, "bash", bashPv(cmd)); len(out) == 0 {
		t.Fatalf("alvo fora do escopo no site de chamada do posicional deveria barrar")
	}
}
