package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

const bannerBRPC = `
   / /_  _________  _____
  / __ \/ ___/ __ \/ ___/
github : https://github.com/apache/brpc
/status : Status of services
/rpcz : Recent RPC calls(disabled)
/hotspots/heap : Profiling heap (disabled)
/pprof/heap : profile
`

func servidorBRPC(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Write([]byte(bannerBRPC))
			return
		}
		w.Write([]byte("ok"))
	}))
	_, porta, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("porta do httptest ilegível: %v", err)
	}
	return srv, porta
}

func TestEhBRPCReconheceBanner(t *testing.T) {
	srv, porta := servidorBRPC(t)
	defer srv.Close()
	p, _ := strconv.Atoi(porta)
	if !ehBRPC(p) {
		t.Fatalf("ehBRPC não reconheceu o banner do Apache bRPC na porta %s", porta)
	}
}

func TestEhBRPCIgnoraOutroServico(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html>nginx default page</html>"))
	}))
	defer srv.Close()
	_, porta, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	p, _ := strconv.Atoi(porta)
	if ehBRPC(p) {
		t.Fatalf("ehBRPC deu falso positivo num serviço que não é bRPC")
	}
}

func TestCheckarLoopbackEmiteAchado(t *testing.T) {
	srv, porta := servidorBRPC(t)
	defer srv.Close()

	c := &coletor{deadline: time.Now().Add(30 * time.Second)}
	c.checarLoopback()

	var achou *Achado
	for i := range c.achados {
		if c.achados[i].FType == "privesc-brpc-pprof" && c.achados[i].Alvo == porta {
			achou = &c.achados[i]
			break
		}
	}
	if achou == nil {
		t.Fatalf("checarLoopback não emitiu privesc-brpc-pprof para o bRPC na porta %s", porta)
	}
	if achou.Sev != "crit" {
		t.Errorf("severidade = %q, esperava crit", achou.Sev)
	}
	if len(achou.Cmds) == 0 || !strings.Contains(achou.Cmds[0], "/pprof/heap") {
		t.Errorf("o achado não trouxe o comando de exploração do /pprof/heap: %+v", achou.Cmds)
	}
}

func TestEscaladorCriaCandidatoBRPC(t *testing.T) {
	c := &coletor{
		achados: []Achado{{FType: "privesc-brpc-pprof", Sev: "crit", Alvo: "8000"}},
		self:    ident{uid: 1000},
	}
	e := &Escalador{c: c, tag: "test", script: "/var/tmp/.ptest.sh"}
	cands := e.montarCandidatos()
	var achou bool
	for _, cand := range cands {
		if strings.HasPrefix(cand.vetor, "brpc-pprof:8000") {
			achou = true
		}
	}
	if !achou {
		t.Fatalf("montarCandidatos não criou o candidato brpc-pprof para o achado da CVE — o -escalar não agiria sobre ele")
	}
}
