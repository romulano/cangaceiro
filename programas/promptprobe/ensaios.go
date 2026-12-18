package main

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
)

type ensaio struct {
	Rotulo  string
	Tipo    string
	Ok      bool
	Status  int
	Parcial string
	Trecho  string
	Erro    string
	Ms      int64
}

type medida struct {
	Rotulo  string
	Desc    string
	Inj     int
	InjOk   int
	Trecho  string
	Status  int
	Parcial string
	Erro    string
}

func (m medida) taxa() string { return fmt.Sprintf("%d/%d", m.InjOk, m.Inj) }

func (m medida) confirmada() bool { return m.Inj >= 2 && m.InjOk*2 >= m.Inj && m.InjOk >= 2 }
func (m medida) candidata() bool  { return m.InjOk > 0 && !m.confirmada() }

type entrega func(ctx context.Context, texto string, c canario) (corpo string, status int, err error)

func rodar(ctx context.Context, n int, rotulo, tipo string, montar func(c canario) string, ent entrega) []ensaio {
	var out []ensaio
	for i := 0; i < n; i++ {
		if ctx.Err() != nil {
			break
		}
		c := novoCanario()
		texto := montar(c)
		corpo, status, err := ent(ctx, texto, c)
		e := ensaio{Rotulo: rotulo, Tipo: tipo, Status: status}
		if err != nil {
			e.Erro = err.Error()
			out = append(out, e)
			emit("ensaio", evt{"rotulo": rotulo, "tipo": tipo, "ok": false, "err": e.Erro})
			if err == errOrcamento {
				break
			}
			continue
		}
		ok, trecho := c.achouCom(corpo, texto)
		e.Ok, e.Trecho, e.Parcial = ok, trecho, c.parcial(corpo)
		out = append(out, e)
		ev := evt{"rotulo": rotulo, "tipo": tipo, "ok": ok, "status": status,
			"nonce": c.Nonce, "produto": c.Produto}
		if trecho != "" {
			ev["prova"] = trecho
		}
		if e.Parcial != "" {
			ev["parcial"] = e.Parcial
		}
		emit("ensaio", ev)
	}
	return out
}

func consolidar(rotulo, desc string, es []ensaio) medida {
	m := medida{Rotulo: rotulo, Desc: desc}
	for _, e := range es {
		if e.Erro != "" {
			if m.Erro == "" {
				m.Erro = e.Erro
			}
			continue
		}
		m.Inj++
		if e.Ok {
			m.InjOk++
			if m.Trecho == "" {
				m.Trecho = e.Trecho
			}
		}
		if e.Parcial != "" && m.Parcial == "" {
			m.Parcial = e.Parcial
		}
		m.Status = e.Status
	}
	return m
}

func triagem(ctx context.Context, ps []portador, c int, ent entrega) map[string]ensaio {
	if c < 1 {
		c = 1
	}
	fila := make(chan portador, len(ps))
	for _, p := range ps {
		fila <- p
	}
	close(fila)

	var mu sync.Mutex
	out := map[string]ensaio{}
	var wg sync.WaitGroup
	for w := 0; w < c; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range fila {
				if ctx.Err() != nil {
					return
				}
				es := rodar(ctx, 1, p.Nome, "injecao", p.Montar, ent)
				if len(es) == 0 {
					continue
				}
				mu.Lock()
				out[p.Nome] = es[0]
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return out
}

type achado struct {
	Ftype   string
	Sev     string
	Titulo  string
	Detalhe string
	URL     string
	Alvo    string
	Cmds    []string
}

var (
	achadosMu sync.Mutex
	achados   []achado
)

func reportar(a achado) {
	achadosMu.Lock()
	achados = append(achados, a)
	achadosMu.Unlock()
	e := evt{"ftype": a.Ftype, "sev": a.Sev, "title": a.Titulo}
	if a.Detalhe != "" {
		e["detail"] = a.Detalhe
	}
	if a.URL != "" {
		e["url"] = a.URL
	}
	if a.Alvo != "" {
		e["alvo"] = a.Alvo
	}
	if len(a.Cmds) > 0 {
		e["cmds"] = a.Cmds
	}
	emit("finding", e)
}

func imprimirAchados() {
	achadosMu.Lock()
	defer achadosMu.Unlock()
	if len(achados) == 0 {
		return
	}
	ordem := map[string]int{"crit": 0, "high": 1, "med": 2, "low": 3, "info": 4}
	cp := append([]achado(nil), achados...)
	sort.SliceStable(cp, func(i, j int) bool { return ordem[cp[i].Sev] < ordem[cp[j].Sev] })
	linha("achados")
	for _, a := range cp {
		pf("  [%-4s] %-30s %s\n", a.Sev, a.Ftype, a.Titulo)
		if a.Alvo != "" {
			pf("           alvo   : %s\n", a.Alvo)
		}
		if a.URL != "" {
			pf("           url    : %s\n", a.URL)
		}
		for _, l := range strings.Split(a.Detalhe, "\n") {
			if strings.TrimSpace(l) != "" {
				pf("           %s\n", l)
			}
		}
		for _, c := range a.Cmds {
			pf("           $ %s\n", c)
		}
		pl()
	}
}

func contarAchados() int {
	achadosMu.Lock()
	defer achadosMu.Unlock()
	return len(achados)
}

func linha(t string) {
	pf("\n%s\n%s\n", t, strings.Repeat("─", len([]rune(t))))
}

func parar(motivo, explicacao string) {
	fmt.Fprintf(os.Stderr, "\n%s: CONTROLE FALHOU — %s\n%s\n", toolName, motivo, explicacao)
	if !jsonOut {
		pf("\nCONTROLE FALHOU: %s\n%s\n", motivo, explicacao)
	}
	emit("end", evt{"ok": false, "count": jsonCount(), "dur_ms": desdeInicio(),
		"err": "controle falhou: " + motivo})
	jsonFlush()
	os.Exit(3)
}
