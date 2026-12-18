package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"
)

const (
	tetoBackoff = 10 * time.Second
	tetoBounty  = 20.0
)

type limitador struct {
	mu      sync.Mutex
	base    time.Duration
	atual   time.Duration
	proximo time.Time
	freadas int
	avisou  bool
}

func novoLimitador(rps float64) *limitador {
	if rps <= 0 || rps > tetoBounty {
		rps = tetoBounty
	}
	return &limitador{
		base:  time.Duration(float64(time.Second) / rps),
		atual: time.Duration(float64(time.Second) / rps),
	}
}

func (l *limitador) esperar(ctx context.Context) error {
	l.mu.Lock()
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
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *limitador) observar(resp *http.Response) {
	if resp == nil {
		return
	}
	if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusServiceUnavailable {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.freadas++
	novo := l.atual * 2
	if novo < 250*time.Millisecond {
		novo = 250 * time.Millisecond
	}
	if ra := resp.Header.Get("Retry-After"); ra != "" {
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
	l.atual = novo
	if !l.avisou {
		l.avisou = true
		fmt.Fprintf(os.Stderr,
			"%s: o alvo respondeu %d — freando para 1 requisição a cada %s. "+
				"Ensaio obtido sob 429 não conta como \"não vulnerável\".\n",
			toolName, resp.StatusCode, novo.Round(time.Millisecond))
		emit("log", evt{"msg": fmt.Sprintf("rate limit do alvo (%d): intervalo agora %s",
			resp.StatusCode, novo.Round(time.Millisecond)), "lvl": "warn"})
	}
}

func (l *limitador) resumo() (freadas int, intervalo time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.freadas, l.atual
}
