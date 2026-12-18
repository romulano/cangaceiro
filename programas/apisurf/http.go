package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type resposta struct {
	Status int
	Len    int
	Corpo  string
	CType  string
	Title  string
	Sim    string
	MS     int
	Hdr    http.Header
	Err    error
}

type cliente struct {
	hc      *http.Client
	lim     *limitador
	maxBody int64
}

func novoCliente(timeout time.Duration, lim *limitador) *cliente {
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConnsPerHost: 8,
		DialContext:         (&net.Dialer{Timeout: timeout}).DialContext,
		DisableCompression:  true,
	}
	return &cliente{
		hc: &http.Client{
			Transport: tr,
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		lim:     lim,
		maxBody: 2 << 20,
	}
}

func (c *cliente) fazer(ctx context.Context, metodo, url string, hdrs []hdrKV, corpo string) resposta {
	if err := c.lim.esperar(ctx); err != nil {
		return resposta{Err: err}
	}
	var rd io.Reader
	if corpo != "" {
		rd = strings.NewReader(corpo)
	}
	req, err := http.NewRequestWithContext(ctx, metodo, url, rd)
	if err != nil {
		return resposta{Err: err}
	}
	req.Header.Set("User-Agent", uaPadrao)
	req.Header.Set("Accept", "*/*")
	for _, h := range hdrs {
		req.Header.Set(h.K, h.V)
	}
	t0 := time.Now()
	resp, err := c.hc.Do(req)
	if err != nil {
		return resposta{Err: err, MS: int(time.Since(t0).Milliseconds())}
	}
	defer resp.Body.Close()
	c.lim.observar(resp)
	b, _ := io.ReadAll(io.LimitReader(resp.Body, c.maxBody))
	r := resposta{
		Status: resp.StatusCode,
		Len:    len(b),
		Corpo:  string(b),
		CType:  resp.Header.Get("Content-Type"),
		Title:  tituloDe(b),
		Sim:    SimHashHex(SimHash(b)),
		MS:     int(time.Since(t0).Milliseconds()),
		Hdr:    resp.Header,
	}
	return r
}

const uaPadrao = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36 apisurf"

var reTitulo = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
var reEspaco = regexp.MustCompile(`\s+`)

func tituloDe(b []byte) string {
	if len(b) > 256<<10 {
		b = b[:256<<10]
	}
	m := reTitulo.FindSubmatch(b)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(reEspaco.ReplaceAllString(string(m[1]), " "))
}

func mesmaCara(a, b resposta) bool {
	if a.Status != b.Status {
		return false
	}
	if a.Title != b.Title {
		return false
	}
	ha, oka := ParseSimHash(a.Sim)
	hb, okb := ParseSimHash(b.Sim)
	if oka && okb {
		return Hamming(ha, hb) <= 3
	}
	return a.Len == b.Len
}

func juntarURL(base, caminho string) string {
	base = strings.TrimRight(base, "/")
	if strings.HasPrefix(caminho, "http://") || strings.HasPrefix(caminho, "https://") {
		return caminho
	}
	if !strings.HasPrefix(caminho, "/") {
		caminho = "/" + caminho
	}
	return base + caminho
}

func resumoResp(r resposta) string {
	if r.Err != nil {
		return "erro: " + r.Err.Error()
	}
	return fmt.Sprintf("%d %dB sim=%s", r.Status, r.Len, r.Sim)
}
