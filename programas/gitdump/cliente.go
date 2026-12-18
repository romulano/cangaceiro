package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

var errFreio = errors.New("o alvo respondeu 429/503 três vezes seguidas")

var errTeto = errors.New("teto de objetos atingido")

const maxCorpo = 512 << 20

type resposta struct {
	url    string
	status int
	corpo  []byte
	ctype  string
	hdr    http.Header
	ms     int64
}

func (r *resposta) ok() bool { return r != nil && r.status >= 200 && r.status < 300 }

type cliente struct {
	hc    *http.Client
	hcIns *http.Client
	base  string
	extra [][2]string
	lim   *limitador
	ctx   context.Context
	verb  bool

	tlsMu     sync.Mutex
	semTLS    bool
	motivoTLS string

	mu       cliMu
	inicio   time.Time
	reqs     int
	bytesIn  int64
	freadas  int
	seguidas int
	freou    bool
}

type cliMu struct{ sync.Mutex }

func novoCliente(ctx context.Context, base string, rps float64, extra [][2]string, timeout time.Duration, inseguro, verb bool) *cliente {
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		MaxIdleConnsPerHost: 16,
		DisableCompression:  false,
		DialContext:         (&net.Dialer{Timeout: timeout}).DialContext,
		TLSHandshakeTimeout: timeout,
	}
	trIns := tr.Clone()
	trIns.TLSClientConfig = tlsInseguro()
	return &cliente{
		hc:     &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: naoSeguirParaFora},
		hcIns:  &http.Client{Transport: trIns, Timeout: timeout, CheckRedirect: naoSeguirParaFora},
		base:   base,
		extra:  extra,
		lim:    novoLimitador(rps),
		ctx:    ctx,
		verb:   verb,
		semTLS: inseguro,
		inicio: time.Now(),
	}
}

func (c *cliente) aoVivo() *http.Client {
	c.tlsMu.Lock()
	defer c.tlsMu.Unlock()
	if c.semTLS {
		return c.hcIns
	}
	return c.hc
}

func (c *cliente) cairParaInseguro(err error) bool {
	if !ehErroDeCertificado(err) {
		return false
	}
	c.tlsMu.Lock()
	primeira := !c.semTLS
	c.semTLS = true
	if primeira {
		c.motivoTLS = err.Error()
	}
	c.tlsMu.Unlock()
	if primeira {
		fmt.Fprintf(os.Stderr, "%s: o certificado de %s não valida (%v) — refazendo SEM validar TLS.\n",
			toolName, c.base, err)
		fmt.Fprintf(os.Stderr, "%s: isto é o mesmo que -k. Continua valendo tudo o mais: só GET e HEAD, teto de requisições, nada escrito no alvo.\n", toolName)
		emit("log", evt{"lvl": "warn", "msg": "certificado não validado: " + err.Error(), "url": c.base})
	}
	return true
}

func (c *cliente) notaTLS() string {
	c.tlsMu.Lock()
	defer c.tlsMu.Unlock()
	switch {
	case c.motivoTLS != "":
		return "certificado NÃO validado (queda automática): " + c.motivoTLS
	case c.semTLS && strings.HasPrefix(c.base, "https://"):
		return "certificado NÃO validado (-k pedido na linha de comando)"
	}
	return ""
}

func naoSeguirParaFora(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return http.ErrUseLastResponse
	}
	if req.URL.Host != via[0].URL.Host {
		return http.ErrUseLastResponse
	}
	return nil
}

func (c *cliente) get(rel string) (*resposta, error) { return c.pedir("GET", rel, "") }

func (c *cliente) getRange(rel string, ini, fim int64) (*resposta, error) {
	return c.pedir("GET", rel, fmt.Sprintf("bytes=%d-%d", ini, fim))
}

func (c *cliente) pedir(metodo, rel, faixa string) (*resposta, error) {
	if metodo != "GET" && metodo != "HEAD" {
		return nil, fmt.Errorf("método %s não é permitido: gitdump só lê", metodo)
	}
	c.mu.Lock()
	freou := c.freou
	c.mu.Unlock()
	if freou {
		return nil, errFreio
	}
	if err := c.lim.esperar(c.ctx); err != nil {
		return nil, err
	}
	u := c.url(rel)
	req, err := http.NewRequestWithContext(c.ctx, metodo, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", uaPadrao)
	req.Header.Set("Accept", "*/*")
	for _, h := range c.extra {
		req.Header.Set(h[0], h[1])
	}
	if faixa != "" {
		req.Header.Set("Range", faixa)
	}
	t0 := time.Now()
	resp, err := c.aoVivo().Do(req)
	c.mu.Lock()
	c.reqs++
	c.mu.Unlock()
	if err != nil && c.cairParaInseguro(err) {
		if espera := c.lim.esperar(c.ctx); espera != nil {
			return nil, espera
		}
		resp, err = c.hcIns.Do(req)
		c.mu.Lock()
		c.reqs++
		c.mu.Unlock()
	}
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	corpo, err := io.ReadAll(io.LimitReader(resp.Body, maxCorpo))
	if err != nil {
		return nil, err
	}
	r := &resposta{url: u, status: resp.StatusCode, corpo: corpo,
		ctype: resp.Header.Get("Content-Type"), hdr: resp.Header,
		ms: time.Since(t0).Milliseconds()}
	c.contabilizar(r)
	if c.verb {
		fmt.Fprintf(os.Stderr, "  %s %s -> %d (%d bytes)\n", metodo, rel, r.status, len(corpo))
	}
	c.mu.Lock()
	freou = c.freou
	c.mu.Unlock()
	if freou {
		return r, errFreio
	}
	return r, nil
}

func (c *cliente) contabilizar(r *resposta) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.bytesIn += int64(len(r.corpo))
	if r.status == 429 || r.status == 503 {
		c.freadas++
		c.seguidas++
		if c.seguidas >= 3 && !c.freou {
			c.freou = true
			fmt.Fprintf(os.Stderr, "%s: três %d seguidos — parando. Rate limit é AUSÊNCIA DE TESTE, não ausência de vulnerabilidade.\n", toolName, r.status)
		}
	} else {
		c.seguidas = 0
	}
	if r.status == 429 || r.status == 503 {
		c.lim.observar(r)
	}
}

func (c *cliente) url(rel string) string {
	if strings.HasPrefix(rel, "http://") || strings.HasPrefix(rel, "https://") {
		return rel
	}
	return c.base + strings.TrimPrefix(rel, "/")
}

func (c *cliente) raiz() string {
	return strings.TrimSuffix(strings.TrimSuffix(c.base, ".git/"), ".svn/")
}

func (c *cliente) stats() (reqs int, bytesIn int64, freadas int, rps float64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d := time.Since(c.inicio).Seconds()
	if d <= 0 {
		d = 0.001
	}
	return c.reqs, c.bytesIn, c.freadas, float64(c.reqs) / d
}

func (c *cliente) parou() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.freou
}

const tetoBackoff = 10 * time.Second

type limitador struct {
	mu      sync.Mutex
	base    time.Duration
	atual   time.Duration
	proximo time.Time
	avisou  bool
}

func novoLimitador(rps float64) *limitador {
	l := &limitador{}
	if rps > 0 {
		l.base = time.Duration(float64(time.Second) / rps)
		l.atual = l.base
	}
	return l
}

func (l *limitador) esperar(ctx context.Context) error {
	l.mu.Lock()
	if l.atual == 0 {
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
	l.mu.Lock()
	defer l.mu.Unlock()
	novo := l.atual * 2
	if novo < 250*time.Millisecond {
		novo = 250 * time.Millisecond
	}
	if ra := r.hdr.Get("Retry-After"); ra != "" {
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
		fmt.Fprintf(os.Stderr, "%s: o alvo respondeu %d — freando para 1 requisição a cada %s.\n",
			toolName, r.status, novo.Round(time.Millisecond))
	}
}
