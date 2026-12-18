package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

type resposta struct {
	Status int
	Header http.Header
	Corpo  string
	Bytes  int
	Ms     int64
	URL    string
}

type orcamento struct {
	mu       sync.Mutex
	teto     int
	usado    int
	estourou bool
}

func novoOrcamento(teto int) *orcamento { return &orcamento{teto: teto} }

func (o *orcamento) reservar() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.teto > 0 && o.usado >= o.teto {
		if !o.estourou {
			o.estourou = true
			fmt.Fprintf(os.Stderr, "%s: teto de %d requisições atingido (-max-req). "+
				"O que faltava NÃO foi testado.\n", toolName, o.teto)
			emit("log", evt{"msg": "orçamento esgotado", "lvl": "warn"})
		}
		return false
	}
	o.usado++
	return true
}

func (o *orcamento) estado() (usado, teto int, estourou bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.usado, o.teto, o.estourou
}

type cliente struct {
	hc      *http.Client
	lim     *limitador
	orc     *orcamento
	headers []string
	cookie  string
	agente  string
	maxLen  int64
}

func novoCliente(o *opcoes) *cliente {
	tr := &http.Transport{
		Proxy:             http.ProxyFromEnvironment,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives: os.Getenv("REVEZADOR_POR_REQUEST") == "1",
		MaxIdleConns:      32,
	}
	return &cliente{
		hc:      &http.Client{Transport: tr, Timeout: o.timeout},
		lim:     novoLimitador(o.rate),
		orc:     novoOrcamento(o.maxReq),
		headers: o.headers,
		cookie:  o.cookie,
		agente:  o.agente,
		maxLen:  o.maxCorpo,
	}
}

var errOrcamento = fmt.Errorf("orçamento de requisições esgotado")

func (c *cliente) fazer(ctx context.Context, metodo, alvo string, corpo []byte, extra http.Header) (*resposta, error) {
	if !c.orc.reservar() {
		return nil, errOrcamento
	}
	if err := c.lim.esperar(ctx); err != nil {
		return nil, err
	}
	var rd io.Reader
	if corpo != nil {
		rd = bytes.NewReader(corpo)
	}
	req, err := http.NewRequestWithContext(ctx, metodo, alvo, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.agente)
	req.Header.Set("Accept", "*/*")
	if corpo != nil && len(corpo) > 0 {
		if bytes.HasPrefix(bytes.TrimSpace(corpo), []byte("{")) ||
			bytes.HasPrefix(bytes.TrimSpace(corpo), []byte("[")) {
			req.Header.Set("Content-Type", "application/json")
		} else {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	for _, h := range c.headers {
		if k, v, ok := strings.Cut(h, ":"); ok {
			req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
	if c.cookie != "" {
		req.Header.Set("Cookie", c.cookie)
	}
	for k, vs := range extra {
		for _, v := range vs {
			req.Header.Set(k, v)
		}
	}
	ini := time.Now()
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, c.maxLen))
	c.lim.observar(resp)
	return &resposta{
		Status: resp.StatusCode,
		Header: resp.Header.Clone(),
		Corpo:  string(b),
		Bytes:  len(b),
		Ms:     time.Since(ini).Milliseconds(),
		URL:    alvo,
	}, nil
}

func (c *cliente) fazerMultipart(ctx context.Context, alvo, campo, nome string, dados []byte, campos map[string]string) (*resposta, error) {
	if !c.orc.reservar() {
		return nil, errOrcamento
	}
	if err := c.lim.esperar(ctx); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for k, v := range campos {
		w.WriteField(k, v)
	}
	fw, err := w.CreateFormFile(campo, nome)
	if err != nil {
		return nil, err
	}
	fw.Write(dados)
	w.Close()

	req, err := http.NewRequestWithContext(ctx, "POST", alvo, bytes.NewReader(buf.Bytes()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.Header.Set("User-Agent", c.agente)
	for _, h := range c.headers {
		if k, v, ok := strings.Cut(h, ":"); ok {
			req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
	if c.cookie != "" {
		req.Header.Set("Cookie", c.cookie)
	}
	ini := time.Now()
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, c.maxLen))
	c.lim.observar(resp)
	return &resposta{Status: resp.StatusCode, Header: resp.Header.Clone(),
		Corpo: string(b), Bytes: len(b), Ms: time.Since(ini).Milliseconds(), URL: alvo}, nil
}

func aplicar(molde, marca, valor, esc string) string {
	if !strings.Contains(molde, marca) {
		return molde
	}
	switch escolherEscape(molde, esc) {
	case "json":
		b, _ := json.Marshal(valor)
		valor = string(b[1 : len(b)-1])
	case "form":
		valor = url.QueryEscape(valor)
	}
	return strings.ReplaceAll(molde, marca, valor)
}

func escolherEscape(molde, esc string) string {
	switch esc {
	case "json", "form", "raw":
		return esc
	}
	t := strings.TrimSpace(molde)
	if strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
		return "json"
	}
	if strings.Contains(t, "=") && !strings.Contains(t, "\n") {
		return "form"
	}
	return "raw"
}

func idSessao() string {
	var b strings.Builder
	for i := 0; i < 12; i++ {
		b.WriteByte(alfabetoNonce[sorteio(len(alfabetoNonce))])
	}
	return b.String()
}

func primeiraLinha(s string, n int) string {
	s = strings.TrimSpace(s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
