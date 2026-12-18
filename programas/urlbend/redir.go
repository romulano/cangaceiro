package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type servidorProva struct {
	base     string
	alvoFim  string
	ln       net.Listener
	srv      *http.Server
	mu       sync.Mutex
	hits     []Hit
	entregue int
	hops     map[string]int
	maxHops  int
	verbose  bool
}

func novoServidorProva(bindAddr, base, alvoFim string, verbose bool) (*servidorProva, error) {
	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return nil, err
	}
	s := &servidorProva{
		base: strings.TrimRight(base, "/"), alvoFim: alvoFim, ln: ln,
		hops: map[string]int{}, maxHops: 2, verbose: verbose,
	}
	if s.base == "" {
		s.base = "http://" + ln.Addr().String()
	}
	s.srv = &http.Server{Handler: http.HandlerFunc(s.tratar), ReadHeaderTimeout: 10 * time.Second}
	go s.srv.Serve(ln)
	return s, nil
}

func (s *servidorProva) endereco() string { return s.ln.Addr().String() }

func (s *servidorProva) porta() int {
	if a, ok := s.ln.Addr().(*net.TCPAddr); ok {
		return a.Port
	}
	return 0
}

func (s *servidorProva) tratar(w http.ResponseWriter, r *http.Request) {
	hdrs := map[string]string{}
	for k, v := range r.Header {
		hdrs[k] = strings.Join(v, ", ")
	}
	hdrs["Host"] = r.Host
	linha := r.Method + " " + r.URL.RequestURI() + " " + r.Proto
	h := Hit{
		Linha: linha, SrcIP: soHost(r.RemoteAddr), UA: r.UserAgent(),
		Hdrs: hdrs, T: time.Now(), Hop: hopDoCaminho(linha), Origem: "servidor-embutido",
	}
	h.Nonce = correlacionar(linha, r.Host, hdrs)
	if h.Nonce != "" {
		s.mu.Lock()
		s.hits = append(s.hits, h)
		s.mu.Unlock()
		if s.verbose {
			fmt.Fprintf(os.Stderr, "  hit %s %s de %s (%s)\n", h.Hop, h.Nonce, h.SrcIP, h.UA)
		}
	}

	cam := r.URL.Path
	switch {
	case strings.HasPrefix(cam, "/h1/") && h.Nonce != "":
		if s.permitirHop(h.Nonce) {
			w.Header().Set("Location", s.base+"/h2/"+h.Nonce)
			w.WriteHeader(http.StatusFound)
			return
		}
	case strings.HasPrefix(cam, "/h2/") && h.Nonce != "":
		if s.permitirHop(h.Nonce) && s.alvoFim != "" {
			w.Header().Set("Location", s.alvoFim)
			w.WriteHeader(http.StatusFound)
			return
		}
	}
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, "ok\n")
}

func (s *servidorProva) permitirHop(nonce string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hops[nonce] >= s.maxHops {
		return false
	}
	s.hops[nonce]++
	return true
}

func (s *servidorProva) descricao() string { return "servidor embutido em " + s.base }

func (s *servidorProva) novos() []Hit {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.hits[s.entregue:]
	s.entregue = len(s.hits)
	return append([]Hit(nil), out...)
}

func (s *servidorProva) fechar() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	s.srv.Shutdown(ctx)
}
