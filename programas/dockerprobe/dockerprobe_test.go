package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestStr(t *testing.T) {
	if str(nil) != "?" {
		t.Error("nil deveria virar ?")
	}
	if str("1.41") != "1.41" {
		t.Error("string passthrough")
	}
	if got := str(42); got != "42" {
		t.Errorf("número: %s", got)
	}
}

func hostPorta(t *testing.T, raw string) (string, int) {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := strconv.Atoi(u.Port())
	return u.Hostname(), p
}

// Regressão (OR→AND): um health-check que responde 200 "OK" a qualquer caminho,
// SEM o cabeçalho Api-Version, não pode ser confundido com o Docker Engine.
func TestPingSemApiVersionNaoEhDocker(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte("OK"))
	}))
	defer srv.Close()
	h, p := hostPorta(t, srv.URL)
	o := &opcoes{host: h, porta: p, ua: "t", timeout: 5 * time.Second}
	if provar(o, "http", p) {
		t.Error(`200 "OK" sem Api-Version não deveria virar achado de Docker`)
	}
}

// /_ping com corpo "OK" E cabeçalho Api-Version confirma Docker.
func TestPingComApiVersionEhDocker(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/_ping") {
			w.Header().Set("Api-Version", "1.41")
			w.WriteHeader(200)
			w.Write([]byte("OK"))
			return
		}
		// /version não-JSON (força o fallback para /_ping); loot vazio
		w.Write([]byte("nope"))
	}))
	defer srv.Close()
	h, p := hostPorta(t, srv.URL)
	o := &opcoes{host: h, porta: p, ua: "t", timeout: 5 * time.Second}
	if !provar(o, "http", p) {
		t.Error(`/_ping "OK" + Api-Version deveria confirmar Docker`)
	}
}

// JSON de /version com ApiVersion confirma Docker direto.
func TestVersionJSONEhDocker(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/version"):
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"ApiVersion":"1.41","Version":"20.10.7","Os":"linux","Arch":"amd64"}`))
		case strings.HasPrefix(r.URL.Path, "/containers/"), strings.HasPrefix(r.URL.Path, "/images/"):
			w.Write([]byte(`[]`))
		default:
			w.Write([]byte("{}"))
		}
	}))
	defer srv.Close()
	h, p := hostPorta(t, srv.URL)
	o := &opcoes{host: h, porta: p, ua: "t", timeout: 5 * time.Second}
	if !provar(o, "http", p) {
		t.Error("JSON /version com ApiVersion deveria confirmar Docker")
	}
}
