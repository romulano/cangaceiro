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

const tetoBackoff = 10 * time.Second

type limitador struct {
	mu       sync.Mutex
	base     time.Duration
	atual    time.Duration
	proximo  time.Time
	freadas  int
	avisou   bool
	desligar bool
}

func novoLimitador(rps float64) *limitador {
	l := &limitador{desligar: true}
	if rps > 0 {
		l.base = time.Duration(float64(time.Second) / rps)
		l.atual = l.base
		l.desligar = false
	}
	return l
}

func (l *limitador) esperar(ctx context.Context) error {
	l.mu.Lock()
	if l.desligar && l.atual == 0 {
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
	l.desligar = false
	if !l.avisou {
		l.avisou = true
		fmt.Fprintf(os.Stderr,
			"%s: o alvo respondeu %d — freando para 1 requisição a cada %s. "+
				"Respostas obtidas sob 429 não valem como \"não vulnerável\".\n",
			toolName, resp.StatusCode, novo.Round(time.Millisecond))
	}
	emit("log", evt{"msg": fmt.Sprintf("rate limit do alvo (%d): intervalo agora %s",
		resp.StatusCode, novo.Round(time.Millisecond))})
}

func (l *limitador) resumo() (freadas int, intervalo time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.freadas, l.atual
}
