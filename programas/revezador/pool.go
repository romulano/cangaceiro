package main

import (
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
)

type Upstream struct {
	URL  *url.URL
	Nome string

	falhas atomic.Int64
	usos   atomic.Int64
}

func (u *Upstream) Esquema() string { return strings.ToLower(u.URL.Scheme) }

func (u *Upstream) EhSocks() bool {
	e := u.Esquema()
	return e == "socks5" || e == "socks5h"
}

type Pool struct {
	ups []*Upstream
	n   atomic.Uint64
	mu  sync.RWMutex
}

func NovaPool(ups []*Upstream) *Pool { return &Pool{ups: ups} }

func (p *Pool) Tamanho() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.ups)
}

func (p *Pool) Lista() []*Upstream {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return append([]*Upstream(nil), p.ups...)
}

func (p *Pool) Proximo() (*Upstream, int) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.ups) == 0 {
		return nil, 0
	}
	i := int((p.n.Add(1) - 1) % uint64(len(p.ups)))
	return p.ups[i], i + 1
}

func (p *Pool) Trocar(ups []*Upstream) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ups = ups
	p.n.Store(0)
}

func LerArquivo(caminho string) ([]*Upstream, error) {
	b, err := os.ReadFile(caminho)
	if err != nil {
		return nil, err
	}
	return LerTexto(string(b))
}

func LerTexto(texto string) ([]*Upstream, error) {
	var ups []*Upstream
	vistos := map[string]bool{}
	for i, linha := range strings.Split(texto, "\n") {
		l := strings.TrimSpace(linha)
		if corte := strings.Index(l, "#"); corte >= 0 {
			l = strings.TrimSpace(l[:corte])
		}
		if l == "" {
			continue
		}
		u, err := interpretar(l)
		if err != nil {
			return nil, fmt.Errorf("linha %d (%q): %w", i+1, l, err)
		}
		if vistos[u.URL.String()] {
			continue
		}
		vistos[u.URL.String()] = true
		ups = append(ups, u)
	}
	if len(ups) == 0 {
		return nil, fmt.Errorf("nenhum proxy na lista")
	}
	return ups, nil
}

func interpretar(s string) (*Upstream, error) {
	bruto := s
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("esquema %q não é http, https nem socks5", u.Scheme)
	}
	if u.Host == "" || u.Port() == "" {
		return nil, fmt.Errorf("falta host:porta")
	}
	return &Upstream{URL: u, Nome: bruto}, nil
}
