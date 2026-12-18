package main

import (
	"fmt"
	"net/url"
	"os"
	"sync"
	"time"
)

type Registro struct {
	verboso bool
	mu      sync.Mutex
}

func (r *Registro) Saida(via, destino string, u *Upstream, pos, total int, dur time.Duration) {
	if !r.verboso {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	fmt.Fprintf(os.Stderr, "[revezador] %-7s %2d/%-2d %-28s %s (%dms)\n",
		via, pos, total, esconderSenha(u), destino, dur.Milliseconds())
}

func (r *Registro) Falha(via, destino string, u *Upstream, pos int, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	fmt.Fprintf(os.Stderr, "[revezador] %-7s %-2d FALHOU %s → %s: %v\n",
		via, pos, esconderSenha(u), destino, err)
}

func (r *Registro) Resumo(p *Pool) {
	ups := p.Lista()
	if len(ups) == 0 {
		return
	}
	fmt.Fprintln(os.Stderr, "[revezador] saídas por proxy:")
	total := int64(0)
	for _, u := range ups {
		total += u.usos.Load()
	}
	for i, u := range ups {
		f := ""
		if n := u.falhas.Load(); n > 0 {
			f = fmt.Sprintf("  (%d falha(s))", n)
		}
		fmt.Fprintf(os.Stderr, "[revezador]   %2d. %-34s %5d%s\n",
			i+1, esconderSenha(u), u.usos.Load(), f)
	}
	fmt.Fprintf(os.Stderr, "[revezador]   total: %d\n", total)
}

func urlUser(nome string) *url.Userinfo { return url.UserPassword(nome, "***") }
