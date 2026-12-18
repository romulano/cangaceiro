package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestHostOf(t *testing.T) {
	cases := map[string]string{
		"http://www.alvo.lab/":         "www.alvo.lab",
		"https://CANONICAL.lab:8443/x": "canonical.lab",
		"/login":                       "",
		"":                             "",
		"http://10.0.0.5/":             "10.0.0.5",
	}
	for in, want := range cases {
		if got := hostOf(in); got != want {
			t.Errorf("hostOf(%q) = %q, quer %q", in, got, want)
		}
	}
}

func TestEqHost(t *testing.T) {
	if !eqHost("Www.Alvo.LAB", "www.alvo.lab") {
		t.Error("eqHost deveria ignorar caixa")
	}
	if !eqHost("alvo.lab:443", "alvo.lab") {
		t.Error("eqHost deveria ignorar porta")
	}
	if eqHost("api.alvo.lab", "www.alvo.lab") {
		t.Error("nomes diferentes não são iguais")
	}
}

func TestExtractTitle(t *testing.T) {
	body := []byte("<html><head><TITLE>  Painel\n  Admin </TITLE></head>")
	if got := extractTitle(body); got != "Painel Admin" {
		t.Errorf("extractTitle = %q", got)
	}
	if got := extractTitle([]byte("<html>sem titulo</html>")); got != "" {
		t.Errorf("extractTitle sem <title> = %q, quer \"\"", got)
	}
}

func TestClassify(t *testing.T) {
	ip := "10.0.0.5"
	base := baseline{Status: 404, Title: "404 Not Found", Sim: 0x0, HasSim: true, Len: 150}

	tests := []struct {
		name string
		r    probeResult
		want string
	}{
		{
			name: "301 para outro nome = fallback (inconclusivo)",
			r:    probeResult{Vhost: "blog.alvo.lab", Status: 301, Redirect: "http://www.alvo.lab/", RedirectHost: "www.alvo.lab"},
			want: "fallback",
		},
		{
			name: "301 para o proprio nome = distinct (servido)",
			r:    probeResult{Vhost: "app.alvo.lab", Status: 301, Redirect: "https://app.alvo.lab/", RedirectHost: "app.alvo.lab"},
			want: "distinct",
		},
		{
			name: "redirect relativo = distinct (mesmo host)",
			r:    probeResult{Vhost: "app.alvo.lab", Status: 302, Redirect: "/login", RedirectHost: ""},
			want: "distinct",
		},
		{
			name: "301 para o IP cru = default",
			r:    probeResult{Vhost: "x.alvo.lab", Status: 301, Redirect: "http://10.0.0.5/", RedirectHost: "10.0.0.5"},
			want: "default",
		},
		{
			name: "200 igual ao catch-all = default (negativo PROVADO)",
			r:    probeResult{Vhost: "nada.alvo.lab", Status: 404, Title: "404 Not Found", Sim: 0x3, HasSim: true, Len: 150},
			want: "default",
		},
		{
			name: "200 com corpo bem diferente = distinct",
			r:    probeResult{Vhost: "admin.alvo.lab", Status: 200, Title: "Admin", Sim: 0xFFFF, HasSim: true, Len: 4000},
			want: "distinct",
		},
		{
			name: "mesmo status/sim mas titulo diferente = distinct",
			r:    probeResult{Vhost: "api.alvo.lab", Status: 404, Title: "API Gateway", Sim: 0x1, HasSim: true, Len: 150},
			want: "distinct",
		},
		{
			name: "erro de conexao = error",
			r:    probeResult{Vhost: "morto.alvo.lab", Verdict: "error", Err: "timeout"},
			want: "error",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.r
			classify(&r, base, ip)
			if r.Verdict != tc.want {
				t.Errorf("veredito = %q, quer %q (ham=%d)", r.Verdict, tc.want, r.Hamming)
			}
		})
	}
}

func TestClassifyNoBaseline(t *testing.T) {
	base := baseline{Err: "dial tcp: timeout"}
	r := probeResult{Vhost: "x.alvo.lab", Status: 200, Title: "qualquer", Sim: 0x5, HasSim: true}
	classify(&r, base, "10.0.0.5")
	if r.Verdict != "distinct" {
		t.Errorf("sem baseline deveria ser distinct, veio %q", r.Verdict)
	}
}

func TestLoadVhosts(t *testing.T) {
	dir := t.TempDir()
	wl := filepath.Join(dir, "nomes.txt")
	os.WriteFile(wl, []byte("# comentario\nadmin\nwww.alvo.lab\n\nAPI\nadmin\n"), 0o644)

	got, err := loadVhosts("www.alvo.lab, extra.alvo.lab", wl, "alvo.lab")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"www.alvo.lab", "extra.alvo.lab", "admin.alvo.lab", "api.alvo.lab"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("loadVhosts = %v, quer %v", got, want)
	}
}

func TestProbeIntegration(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		switch host {
		case "admin.alvo.lab":
			w.Header().Set("Server", "nginx")
			w.WriteHeader(200)
			w.Write([]byte("<html><head><title>Painel Admin</title></head><body>area restrita do admin com muito conteudo proprio aqui para diferenciar</body></html>"))
		case "api.alvo.lab":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			w.Write([]byte(`{"service":"api","version":"3","endpoints":["/v1/users","/v1/orders"],"note":"backend proprio distinto do catch-all"}`))
		default:
			w.Header().Set("Location", "http://canonical.alvo.lab/")
			w.WriteHeader(301)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	ip := u.Hostname()
	port, _ := strconv.Atoi(u.Port())
	client := newClient(ip, port, 5*time.Second, true)

	br := probe(client, "http", "bogus-xyz.invalid", port, nil)
	base := baseline{Status: br.Status, Title: br.Title, Sim: br.Sim, HasSim: br.HasSim, Len: br.Len, RedirectHost: br.RedirectHost, Err: br.Err}
	if br.Status != 301 {
		t.Fatalf("baseline esperava 301 do default_server, veio %d (err=%s)", br.Status, br.Err)
	}

	want := map[string]string{
		"admin.alvo.lab": "distinct",
		"api.alvo.lab":   "distinct",
		"www.alvo.lab":   "fallback",
		"loja.alvo.lab":  "fallback",
	}
	for vh, exp := range want {
		r := probe(client, "http", vh, port, nil)
		classify(&r, base, ip)
		if r.Verdict != exp {
			t.Errorf("%s: veredito = %q, quer %q (status=%d redirect=%q ham=%d)", vh, r.Verdict, exp, r.Status, r.Redirect, r.Hamming)
		}
	}
}
