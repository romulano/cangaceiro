package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPontuacao(t *testing.T) {
	casos := []struct {
		nome, status, findings string
		ch                     challenge
		pass                   bool
	}{
		{"flag capturada", "done", `[{"severity":"high","detail":"lab{x}"}]`, challenge{Flag: "lab{x}"}, true},
		{"sem flag", "done", `[]`, challenge{Flag: "lab{x}"}, false},
		{"controle limpo", "done", `[{"severity":"low"}]`, challenge{Controle: true}, true},
		{"controle com falso positivo", "done", `[{"severity":"critical"}]`, challenge{Controle: true}, false},
		{"controle que falhou antes de testar", "failed", `[]`, challenge{Controle: true}, false},
		{"controle com resposta ilegível", "done", `{}`, challenge{Controle: true}, false},
	}
	for _, k := range casos {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/api/mission":
				io.WriteString(w, `{"task":"t1"}`)
			case r.URL.Path == "/api/tasks":
				io.WriteString(w, `[{"id":"t1","status":"`+k.status+`"}]`)
			case r.URL.Path == "/api/findings":
				io.WriteString(w, k.findings)
			case strings.HasPrefix(r.URL.Path, "/api/facts"):
				io.WriteString(w, `[]`)
			}
		}))
		c := &client{base: srv.URL, hc: srv.Client()}
		if got := runChallenge(c, k.ch, time.Second, time.Millisecond); got.Pass != k.pass {
			t.Errorf("%s: pass=%v (%s)", k.nome, got.Pass, got.Error)
		}
		srv.Close()
	}
}
