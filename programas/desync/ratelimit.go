package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"sync"
	"time"
)

const tetoBackoff = 10 * time.Second

type limitador struct {
	mu      sync.Mutex
	base    time.Duration
	atual   time.Duration
	proximo time.Time
	freadas int
	avisou  bool
	livre   bool
}

func novoLimitador(rps float64) *limitador {
	l := &limitador{livre: true}
	if rps > 0 {
		l.base = time.Duration(float64(time.Second) / rps)
		l.atual = l.base
		l.livre = false
	}
	return l
}

func (l *limitador) esperar(ctx context.Context) error {
	l.mu.Lock()
	if l.livre && l.atual == 0 {
		l.mu.Unlock()
		return ctx.Err()
	}
	agora := time.Now()
	if l.proximo.Before(agora) {
		l.proximo = agora
	}
	quando := l.proximo
	l.proximo = l.proximo.Add(l.atual)
	l.mu.Unlock()

	d := time.Until(quando)
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *limitador) observar(r *resposta) {
	if r == nil || (r.Status != 429 && r.Status != 503) {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.freadas++
	novo := l.atual * 2
	if novo < 250*time.Millisecond {
		novo = 250 * time.Millisecond
	}
	if ra := r.cab("Retry-After"); ra != "" {
		if seg, err := strconv.Atoi(ra); err == nil && seg > 0 {
			novo = time.Duration(seg) * time.Second
		}
	}
	if novo > tetoBackoff {
		novo = tetoBackoff
	}
	if novo <= l.atual {
		return
	}
	l.atual, l.livre = novo, false
	if !l.avisou {
		l.avisou = true
		fmt.Fprintf(os.Stderr,
			"%s: o alvo respondeu %d — freando para 1 requisição a cada %s. "+
				"Resposta obtida sob 429 não vale como \"não vulnerável\".\n",
			toolName, r.Status, novo.Round(time.Millisecond))
	}
	emit("log", evt{"msg": fmt.Sprintf("rate limit do alvo (%d): intervalo agora %s",
		r.Status, novo.Round(time.Millisecond)), "lvl": "warn"})
}

func (l *limitador) resumo() (int, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.freadas, l.atual
}
