package main

import (
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type sonda struct {
	Metodo  string
	URL     string
	Host    string
	Hdrs    [][2]string
	Cookie  string
	Corpo   []byte
	IP      string
	Raw     bool
	RawOpts rawOpts
}

type resposta struct {
	Status int
	Hdr    http.Header
	Corpo  []byte
	MS     int
	IP     string
	Bytes  int
}

type cliente struct {
	limite    *balde
	timeout   time.Duration
	inseguro  bool
	maxBody   int
	ua        string
	rateLimit atomic.Int64
	reqs      atomic.Int64
}

func novoCliente(rate int, timeout time.Duration, inseguro bool, maxBody int, ua string) *cliente {
	return &cliente{limite: novoBalde(rate), timeout: timeout, inseguro: inseguro,
		maxBody: maxBody, ua: ua}
}

type balde struct {
	mu     sync.Mutex
	prox   time.Time
	espaco time.Duration
}

func novoBalde(rate int) *balde {
	if rate < 1 {
		rate = 1
	}
	return &balde{espaco: time.Second / time.Duration(rate)}
}

func (b *balde) esperar(ctx context.Context) error {
	b.mu.Lock()
	agora := time.Now()
	if b.prox.Before(agora) {
		b.prox = agora
	}
	quando := b.prox
	b.prox = b.prox.Add(b.espaco)
	b.mu.Unlock()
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

func (c *cliente) dialer(ip string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, rede, addr string) (net.Conn, error) {
		d := &net.Dialer{Timeout: c.timeout}
		if ip != "" {
			_, porta, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			addr = net.JoinHostPort(ip, porta)
		}
		return d.DialContext(ctx, rede, addr)
	}
}

func (c *cliente) fazer(ctx context.Context, s sonda) (*resposta, error) {
	if err := c.limite.esperar(ctx); err != nil {
		return nil, err
	}
	c.reqs.Add(1)
	if s.Raw {
		return c.fazerRaw(ctx, s)
	}
	u, err := url.Parse(s.URL)
	if err != nil {
		return nil, err
	}
	met := s.Metodo
	if met == "" {
		met = "GET"
	}
	var corpo io.Reader
	if len(s.Corpo) > 0 {
		corpo = strings.NewReader(string(s.Corpo))
	}
	req, err := http.NewRequestWithContext(ctx, met, u.String(), corpo)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.ua)
	req.Header.Set("Accept", "*/*")
	for _, h := range s.Hdrs {
		req.Header[http.CanonicalHeaderKey(h[0])] = []string{h[1]}
	}
	if s.Cookie != "" {
		req.Header.Set("Cookie", s.Cookie)
	}
	if s.Host != "" {
		req.Host = s.Host
	}
	if len(s.Corpo) > 0 {
		req.ContentLength = int64(len(s.Corpo))
		if req.Header.Get("Content-Type") == "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	sni := u.Hostname()
	if s.Host != "" {
		sni = semPorta(s.Host)
	}
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DisableKeepAlives:   true,
		DisableCompression:  true,
		DialContext:         c.dialer(s.IP),
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: c.inseguro, ServerName: sni},
		TLSHandshakeTimeout: c.timeout,
		ForceAttemptHTTP2:   false,
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr, Timeout: c.timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t0 := time.Now()
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, int64(c.maxBody)))
	n, _ := io.Copy(io.Discard, resp.Body)
	r := &resposta{Status: resp.StatusCode, Hdr: resp.Header, Corpo: b,
		MS: int(time.Since(t0).Milliseconds()), IP: s.IP, Bytes: len(b) + int(n)}
	c.contarFreio(r)
	return r, nil
}

func (c *cliente) contarFreio(r *resposta) {
	if r.Status == 429 || r.Status == 503 {
		c.rateLimit.Add(1)
	}
}

func (c *cliente) duasNaMesmaConexao(ctx context.Context, s sonda) (*resposta, *resposta, error) {
	if err := c.limite.esperar(ctx); err != nil {
		return nil, nil, err
	}
	if err := c.limite.esperar(ctx); err != nil {
		return nil, nil, err
	}
	c.reqs.Add(2)
	u, err := url.Parse(s.URL)
	if err != nil {
		return nil, nil, err
	}
	sni := u.Hostname()
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DisableKeepAlives:   os.Getenv("REVEZADOR_POR_REQUEST") == "1",
		DisableCompression:  true,
		MaxIdleConnsPerHost: 1,
		DialContext:         c.dialer(s.IP),
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: c.inseguro, ServerName: sni},
		TLSHandshakeTimeout: c.timeout,
		ForceAttemptHTTP2:   false,
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr, Timeout: c.timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	uma := func() (*resposta, error) {
		req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", c.ua)
		req.Header.Set("Accept", "*/*")
		for _, h := range s.Hdrs {
			req.Header[http.CanonicalHeaderKey(h[0])] = []string{h[1]}
		}
		t0 := time.Now()
		resp, err := hc.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, int64(c.maxBody)))
		io.Copy(io.Discard, resp.Body)
		r := &resposta{Status: resp.StatusCode, Hdr: resp.Header, Corpo: b,
			MS: int(time.Since(t0).Milliseconds()), IP: s.IP, Bytes: len(b)}
		c.contarFreio(r)
		return r, nil
	}
	a, err := uma()
	if err != nil {
		return nil, nil, err
	}
	b, err := uma()
	if err != nil {
		return a, nil, err
	}
	return a, b, nil
}

func resolver(ctx context.Context, host string) []string {
	h := semPorta(host)
	if net.ParseIP(h) != nil {
		return []string{h}
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, h)
	if err != nil {
		return nil
	}
	var out []string
	visto := map[string]bool{}
	for _, ip := range ips {
		s := ip.IP.String()
		if !visto[s] {
			visto[s] = true
			out = append(out, s)
		}
	}
	return out
}

func semPorta(h string) string {
	if x, _, err := net.SplitHostPort(h); err == nil {
		return x
	}
	return h
}

func paralelo(ctx context.Context, n, c int, fn func(ctx context.Context, i int)) {
	if c < 1 {
		c = 1
	}
	if c > n {
		c = n
	}
	if n <= 0 {
		return
	}
	trab := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < c; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range trab {
				if ctx.Err() != nil {
					return
				}
				fn(ctx, i)
			}
		}()
	}
	for i := 0; i < n; i++ {
		select {
		case <-ctx.Done():
			close(trab)
			wg.Wait()
			return
		case trab <- i:
		}
	}
	close(trab)
	wg.Wait()
}

func digest(b []byte) string {
	s := sha1.Sum(b)
	return hex.EncodeToString(s[:8])
}

func normalizar(b []byte, remover ...string) string {
	s := string(b)
	for _, r := range remover {
		if r == "" {
			continue
		}
		s = strings.ReplaceAll(s, r, "")
	}
	return digest([]byte(s))
}

func contemNonce(r *resposta, nonce string) (bool, string) {
	if r == nil {
		return false, ""
	}
	if idx := strings.Index(string(r.Corpo), nonce); idx >= 0 {
		return true, "body"
	}
	if strings.Contains(strings.ToLower(string(r.Corpo)), nonce) {
		return true, "body (caixa alterada)"
	}
	for k, vs := range r.Hdr {
		for _, v := range vs {
			if strings.Contains(strings.ToLower(v), nonce) {
				if strings.EqualFold(k, "Location") {
					return true, "location"
				}
				return true, "header:" + k
			}
		}
	}
	return false, ""
}

func contexto(corpo []byte, nonce string) (classe, trecho string) {
	s := string(corpo)
	i := strings.Index(s, nonce)
	if i < 0 {
		return "", ""
	}
	ini := i - 120
	if ini < 0 {
		ini = 0
	}
	fim := i + len(nonce) + 60
	if fim > len(s) {
		fim = len(s)
	}
	trecho = strings.Join(strings.Fields(s[ini:fim]), " ")
	antes := strings.ToLower(s[ini:i])
	switch {
	case strings.Contains(antes, "<script") && strings.Contains(antes, "src"):
		return "script-src", trecho
	case strings.Contains(antes, "<base") && strings.Contains(antes, "href"):
		return "base-href", trecho
	case strings.Contains(antes, "<link") && strings.Contains(antes, "href"):
		return "link-href", trecho
	case strings.Contains(antes, "<iframe") || strings.Contains(antes, "<img"):
		return "src", trecho
	case strings.Contains(antes, "<form") && strings.Contains(antes, "action"):
		return "form-action", trecho
	}
	return "body", trecho
}

func fmtIPs(ips []string) string {
	if len(ips) == 0 {
		return "(não resolvido)"
	}
	return strings.Join(ips, ", ")
}

func primeiraLinha(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		s = s[:max] + "…"
	}
	return s
}

func fmtDur(d time.Duration) string { return fmt.Sprintf("%.1fs", d.Seconds()) }
