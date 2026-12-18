package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Resultado struct {
	Cand    Candidato
	Aceito  bool
	Status  int
	Len     int
	MS      int
	RID     string
	Motivo  string
	Erro    string
	Enviado time.Time
}

type limitador struct {
	mu   sync.Mutex
	prox time.Time
	gap  time.Duration
}

func novoLimitador(rate float64) *limitador {
	if rate <= 0 {
		rate = 1
	}
	return &limitador{gap: time.Duration(float64(time.Second) / rate)}
}

func (l *limitador) esperar(ctx context.Context) error {
	l.mu.Lock()
	agora := time.Now()
	if l.prox.Before(agora) {
		l.prox = agora
	}
	quando := l.prox
	l.prox = l.prox.Add(l.gap)
	l.mu.Unlock()
	d := time.Until(quando)
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

type enviador struct {
	base        *Req
	cli         *http.Client
	lim         *limitador
	maxBody     int
	idCaminho   string
	marcaAceita string
	marcaRecusa string
	gatilho     string
	verbose     bool
	rateLimited atomic.Int64
	saidaDir    string
}

func novoEnviador(base *Req, o *opcoes) *enviador {
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		MaxIdleConnsPerHost: 8,
		DisableCompression:  true,
	}
	return &enviador{
		base:    base,
		lim:     novoLimitador(o.rate),
		maxBody: 8192,
		cli: &http.Client{
			Transport: tr,
			Timeout:   o.timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		idCaminho:   o.idCaminho,
		marcaAceita: o.marcaAceita,
		marcaRecusa: o.marcaRecusa,
		gatilho:     o.gatilho,
		verbose:     o.verbose,
		saidaDir:    o.saida,
	}
}

func (e *enviador) montar(ctx context.Context, r *Req) (*http.Request, error) {
	var corpo io.Reader
	if len(r.Body) > 0 {
		corpo = bytes.NewReader(r.Body)
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, r.Scheme+"://"+r.Host+r.Path, corpo)
	if err != nil {
		return nil, err
	}
	for _, h := range r.Headers {
		req.Header.Set(h.K, h.V)
	}
	return req, nil
}

func (e *enviador) cadastrar(ctx context.Context, c Candidato) Resultado {
	res := Resultado{Cand: c}
	r, err := injetar(e.base, c.Ponto, c.URL)
	if err != nil {
		res.Erro = err.Error()
		return res
	}
	if err := e.lim.esperar(ctx); err != nil {
		res.Erro = "cancelado"
		return res
	}
	req, err := e.montar(ctx, r)
	if err != nil {
		res.Erro = err.Error()
		return res
	}
	res.Enviado = time.Now()
	t0 := time.Now()
	resp, err := e.cli.Do(req)
	if err != nil {
		res.MS = int(time.Since(t0).Milliseconds())
		res.Erro = err.Error()
		return res
	}
	corpo, _ := io.ReadAll(io.LimitReader(resp.Body, int64(e.maxBody)))
	resp.Body.Close()
	res.MS = int(time.Since(t0).Milliseconds())
	res.Status = resp.StatusCode
	res.Len = len(corpo)
	if resp.StatusCode == 429 || resp.StatusCode == 503 {
		e.rateLimited.Add(1)
	}
	res.Aceito = e.aceitou(resp.StatusCode, corpo)
	if !res.Aceito {
		res.Motivo = resumoCorpo(corpo)
	}
	res.RID = e.extrairID(resp, corpo)
	if e.saidaDir != "" {
		e.gravar(c, r, resp, corpo)
	}
	if res.Aceito && e.gatilho != "" {
		e.dispararGatilho(ctx, c.Nonce)
	}
	return res
}

func (e *enviador) aceitou(status int, corpo []byte) bool {
	s := string(corpo)
	if e.marcaRecusa != "" && strings.Contains(s, e.marcaRecusa) {
		return false
	}
	if e.marcaAceita != "" {
		return strings.Contains(s, e.marcaAceita)
	}
	return status >= 200 && status < 400
}

func (e *enviador) extrairID(resp *http.Response, corpo []byte) string {
	if e.idCaminho == "" {
		return ""
	}
	tipo, nome, ok := strings.Cut(e.idCaminho, ":")
	if !ok {
		return ""
	}
	switch strings.ToLower(tipo) {
	case "hdr", "header":
		v := resp.Header.Get(nome)
		if i := strings.LastIndex(v, "/"); i >= 0 {
			v = v[i+1:]
		}
		return v
	case "json":
		var doc map[string]any
		if json.Unmarshal(corpo, &doc) != nil {
			return ""
		}
		cur := any(doc)
		for _, parte := range strings.Split(nome, ".") {
			m, ok := cur.(map[string]any)
			if !ok {
				return ""
			}
			cur = m[parte]
		}
		switch v := cur.(type) {
		case string:
			return v
		case float64:
			return fmt.Sprintf("%g", v)
		}
	}
	return ""
}

func (e *enviador) dispararGatilho(ctx context.Context, nonce string) {
	cmd := strings.ReplaceAll(e.gatilho, "{{nonce}}", nonce)
	c := exec.CommandContext(ctx, "sh", "-c", cmd)
	saida, err := c.CombinedOutput()
	if e.verbose {
		fmt.Fprintf(os.Stderr, "  gatilho[%s]: %s\n", nonce, strings.TrimSpace(string(saida)))
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "aviso: gatilho falhou (%v) para %s\n", err, nonce)
	}
}

func (e *enviador) gravar(c Candidato, r *Req, resp *http.Response, corpo []byte) {
	nome := fmt.Sprintf("%s/%s-%s.txt", e.saidaDir, c.Nonce, strings.ReplaceAll(c.rotulo(), "/", "_"))
	f, err := os.Create(nome)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s %s://%s%s\n", r.Method, r.Scheme, r.Host, r.Path)
	for _, h := range r.Headers {
		fmt.Fprintf(f, "%s: %s\n", h.K, h.V)
	}
	fmt.Fprintf(f, "\n%s\n\n--- resposta %d ---\n", r.Body, resp.StatusCode)
	for k, v := range resp.Header {
		fmt.Fprintf(f, "%s: %s\n", k, strings.Join(v, ", "))
	}
	fmt.Fprintf(f, "\n%s\n", corpo)
}

func (e *enviador) apagar(ctx context.Context, rid, template string) bool {
	if rid == "" {
		return false
	}
	alvo := template
	if alvo == "" {
		cam, _, _ := strings.Cut(e.base.Path, "?")
		alvo = e.base.Scheme + "://" + e.base.Host + strings.TrimRight(cam, "/") + "/" + rid
	} else {
		alvo = strings.ReplaceAll(alvo, "{{id}}", rid)
	}
	if err := e.lim.esperar(ctx); err != nil {
		return false
	}
	req, err := http.NewRequestWithContext(ctx, "DELETE", alvo, nil)
	if err != nil {
		return false
	}
	for _, h := range e.base.Headers {
		if strings.EqualFold(h.K, "content-type") {
			continue
		}
		req.Header.Set(h.K, h.V)
	}
	resp, err := e.cli.Do(req)
	if err != nil {
		return false
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 400
}

func (e *enviador) rodarLote(ctx context.Context, cands []Candidato, c int, cb func(Resultado)) []Resultado {
	if c < 1 {
		c = 1
	}
	jobs := make(chan Candidato)
	out := make([]Resultado, len(cands))
	idx := make(map[string]int, len(cands))
	for i, cd := range cands {
		idx[cd.Nonce] = i
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i := 0; i < c; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for cd := range jobs {
				if ctx.Err() != nil {
					return
				}
				r := e.cadastrar(ctx, cd)
				mu.Lock()
				out[idx[cd.Nonce]] = r
				mu.Unlock()
				if cb != nil {
					cb(r)
				}
			}
		}()
	}
	for _, cd := range cands {
		select {
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return out
		case jobs <- cd:
		}
	}
	close(jobs)
	wg.Wait()
	return out
}

func resumoCorpo(b []byte) string {
	s := strings.TrimSpace(string(b))
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 220 {
		s = s[:220] + "…"
	}
	return s
}
