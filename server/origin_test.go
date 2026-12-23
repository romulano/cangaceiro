package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func reqWith(host string, hdr map[string]string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "http://"+host+"/api/tasks/start", nil)
	r.Host = host
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	return r
}

func TestSameOriginRequest(t *testing.T) {
	const host = "127.0.0.1:8799"
	cases := []struct {
		name string
		hdr  map[string]string
		want bool
	}{
		{"mesma origem (painel JS)", map[string]string{"Origin": "http://127.0.0.1:8799"}, true},
		{"porta diferente (laboratório) BLOQUEIA", map[string]string{"Origin": "http://127.0.0.1:19999"}, false},
		{"host diferente BLOQUEIA", map[string]string{"Origin": "http://evil.example"}, false},
		{"curl/MCP sem origin passa", map[string]string{}, true},
		{"sec-fetch cross-site BLOQUEIA", map[string]string{"Sec-Fetch-Site": "cross-site"}, false},
		{"sec-fetch same-site (outra porta) BLOQUEIA", map[string]string{"Sec-Fetch-Site": "same-site"}, false},
		{"sec-fetch same-origin passa", map[string]string{"Sec-Fetch-Site": "same-origin"}, true},
	}
	for _, c := range cases {
		if got := sameOriginRequest(reqWith(host, c.hdr)); got != c.want {
			t.Errorf("%s: sameOriginRequest=%v, quero %v", c.name, got, c.want)
		}
	}
}

func TestSecurityHeaders(t *testing.T) {
	rec := httptest.NewRecorder()
	setSecurityHeaders(rec)
	h := rec.Header()
	if h.Get("X-Frame-Options") != "SAMEORIGIN" {
		t.Error("faltou X-Frame-Options: SAMEORIGIN")
	}
	if csp := h.Get("Content-Security-Policy"); csp == "" || !contains(csp, "frame-ancestors 'self'") || !contains(csp, "connect-src 'self'") {
		t.Errorf("CSP incompleta: %q", csp)
	}
	if h.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("faltou nosniff")
	}
}

func contains(s, sub string) bool { return len(s) >= len(sub) && (func() bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}()) }
