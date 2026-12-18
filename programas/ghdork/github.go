package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	apiBase = "https://api.github.com"

	limiteCodigoPorMin = 10
	limiteOutrosPorMin = 30
	limiteSemToken     = 10

	tetoResultados = 1000
	perPageMax     = 100
)

type cliente struct {
	http    *http.Client
	token   string
	base    string
	limCod  *janela
	limOutr *janela
	teto    int
	mu      sync.Mutex
	feitas  int
	espera  time.Duration
	freadas int
}

type janela struct {
	mu    sync.Mutex
	n     int
	marca []time.Time
}

func novaJanela(n int) *janela { return &janela{n: n} }

func (j *janela) esperar(ctx context.Context) error {
	for {
		j.mu.Lock()
		corte := time.Now().Add(-time.Minute)
		viva := j.marca[:0]
		for _, t := range j.marca {
			if t.After(corte) {
				viva = append(viva, t)
			}
		}
		j.marca = viva
		if len(j.marca) < j.n {
			j.marca = append(j.marca, time.Now())
			j.mu.Unlock()
			return nil
		}
		dorme := time.Until(j.marca[0].Add(time.Minute)) + 50*time.Millisecond
		j.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(dorme):
		}
	}
}

func novoCliente(token, base string, teto int) *cliente {
	cod, outr := limiteCodigoPorMin, limiteOutrosPorMin
	if token == "" {
		cod, outr = limiteSemToken, limiteSemToken
	}
	return &cliente{
		http:  &http.Client{Timeout: 30 * time.Second},
		token: token, base: base, teto: teto,
		limCod:  novaJanela(cod),
		limOutr: novaJanela(outr),
	}
}

func tokenDoAmbiente(flagTok string) (string, string) {
	if flagTok != "" {
		return flagTok, "-token"
	}
	for _, v := range []string{"GITHUB_TOKEN", "GH_TOKEN"} {
		if t := os.Getenv(v); t != "" {
			return t, "$" + v
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "gh", "auth", "token").Output()
	if err == nil {
		if t := strings.TrimSpace(string(out)); t != "" {
			return t, "gh auth token"
		}
	}
	return "", ""
}

var errTeto = errors.New("teto de requisições da execução atingido")

var errAuth = errors.New("401 do GitHub: a busca de CÓDIGO exige autenticação válida. " +
	"Verifique -token / $GITHUB_TOKEN, ou rode `gh auth login`")

type resposta struct {
	Status int
	Corpo  []byte
	Hdr    http.Header
}

func (c *cliente) fazer(ctx context.Context, caminho string, codigo bool) (*resposta, error) {
	lim := c.limOutr
	if codigo {
		lim = c.limCod
	}

	for tent := 0; tent < 5; tent++ {
		c.mu.Lock()
		if c.teto > 0 && c.feitas >= c.teto {
			c.mu.Unlock()
			return nil, errTeto
		}
		c.feitas++
		c.mu.Unlock()

		if err := lim.esperar(ctx); err != nil {
			return nil, err
		}

		req, err := http.NewRequestWithContext(ctx, "GET", c.base+caminho, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		req.Header.Set("User-Agent", toolName+"/"+versao)
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}

		res, err := c.http.Do(req)
		if err != nil {
			return nil, err
		}
		b, _ := io.ReadAll(io.LimitReader(res.Body, 8<<20))
		res.Body.Close()

		if res.StatusCode == 403 || res.StatusCode == 429 {
			d := recuo(res.Header, tent)
			c.mu.Lock()
			c.freadas++
			c.espera += d
			c.mu.Unlock()
			emit("log", evt{"lvl": "warn", "msg": fmt.Sprintf(
				"limite de taxa (HTTP %d): recuando %s — %s", res.StatusCode, d.Round(time.Second), motivoRecuo(res.Header))})
			aviso(fmt.Sprintf("limite de taxa (HTTP %d): recuando %s", res.StatusCode, d.Round(time.Second)))
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(d):
			}
			continue
		}
		return &resposta{Status: res.StatusCode, Corpo: b, Hdr: res.Header}, nil
	}
	return nil, errors.New("limite de taxa persistiu depois de 5 tentativas")
}

func recuo(h http.Header, tent int) time.Duration {
	if v := h.Get("retry-after"); v != "" {
		if s, err := strconv.Atoi(v); err == nil && s >= 0 {
			return time.Duration(s)*time.Second + time.Second
		}
	}
	if h.Get("x-ratelimit-remaining") == "0" {
		if v := h.Get("x-ratelimit-reset"); v != "" {
			if ep, err := strconv.ParseInt(v, 10, 64); err == nil {
				if d := time.Until(time.Unix(ep, 0)); d > 0 {
					return d + time.Second
				}
			}
		}
	}
	d := time.Minute
	for i := 0; i < tent; i++ {
		d *= 2
	}
	if d > 15*time.Minute {
		d = 15 * time.Minute
	}
	return d
}

func motivoRecuo(h http.Header) string {
	switch {
	case h.Get("retry-after") != "":
		return "retry-after: " + h.Get("retry-after") + "s"
	case h.Get("x-ratelimit-remaining") == "0":
		return "orçamento primário zerado (x-ratelimit-reset)"
	default:
		return "limite secundário, sem header de recuo — política padrão de 1 min"
	}
}

type ItemCodigo struct {
	Nome  string `json:"name"`
	Path  string `json:"path"`
	SHA   string `json:"sha"`
	URL   string `json:"html_url"`
	Repo  Repo   `json:"repository"`
	Score float64
}

type Repo struct {
	FullName string `json:"full_name"`
	HTMLURL  string `json:"html_url"`
	Desc     string `json:"description"`
	Stars    int    `json:"stargazers_count"`
	Fork     bool   `json:"fork"`
	Push     string `json:"pushed_at"`
	Default  string `json:"default_branch"`
}

type buscaCodigo struct {
	Total      int          `json:"total_count"`
	Incompleto bool         `json:"incomplete_results"`
	Itens      []ItemCodigo `json:"items"`
}

type buscaRepo struct {
	Total      int    `json:"total_count"`
	Incompleto bool   `json:"incomplete_results"`
	Itens      []Repo `json:"items"`
}

func (c *cliente) buscarCodigo(ctx context.Context, q string, max int) ([]ItemCodigo, int, error) {
	var itens []ItemCodigo
	total := -1
	for pag := 1; pag <= 10 && len(itens) < max; pag++ {
		u := fmt.Sprintf("/search/code?q=%s&per_page=%d&page=%d",
			url.QueryEscape(q), perPageMax, pag)
		r, err := c.fazer(ctx, u, true)
		if err != nil {
			return itens, total, err
		}
		if r.Status == 401 {
			return itens, total, errAuth
		}
		if r.Status == 422 {
			return itens, total, fmt.Errorf("422 do GitHub: consulta recusada (%s). "+
				"A busca de código exige pelo menos um termo além dos qualificadores", primeiraMsg(r.Corpo))
		}
		if r.Status != 200 {
			return itens, total, fmt.Errorf("HTTP %d do GitHub: %s", r.Status, primeiraMsg(r.Corpo))
		}
		var b buscaCodigo
		if err := json.Unmarshal(r.Corpo, &b); err != nil {
			return itens, total, err
		}
		total = b.Total
		itens = append(itens, b.Itens...)
		if len(b.Itens) < perPageMax {
			break
		}
	}
	if len(itens) > max {
		itens = itens[:max]
	}
	return itens, total, nil
}

func (c *cliente) buscarRepo(ctx context.Context, q string, max int) ([]Repo, int, error) {
	var itens []Repo
	total := -1
	for pag := 1; pag <= 10 && len(itens) < max; pag++ {
		u := fmt.Sprintf("/search/repositories?q=%s&per_page=%d&page=%d",
			url.QueryEscape(q), perPageMax, pag)
		r, err := c.fazer(ctx, u, false)
		if err != nil {
			return itens, total, err
		}
		if r.Status != 200 {
			return itens, total, fmt.Errorf("HTTP %d do GitHub: %s", r.Status, primeiraMsg(r.Corpo))
		}
		var b buscaRepo
		if err := json.Unmarshal(r.Corpo, &b); err != nil {
			return itens, total, err
		}
		total = b.Total
		itens = append(itens, b.Itens...)
		if len(b.Itens) < perPageMax {
			break
		}
	}
	if len(itens) > max {
		itens = itens[:max]
	}
	return itens, total, nil
}

func (c *cliente) baixarArquivo(ctx context.Context, repo, path, ref string) ([]byte, error) {
	u := fmt.Sprintf("/repos/%s/contents/%s?ref=%s", repo, url.PathEscape(path), url.QueryEscape(ref))
	r, err := c.fazer(ctx, u, false)
	if err != nil {
		return nil, err
	}
	if r.Status != 200 {
		return nil, fmt.Errorf("HTTP %d ao baixar %s", r.Status, path)
	}
	var v struct {
		Conteudo string `json:"content"`
		Encoding string `json:"encoding"`
		Tamanho  int    `json:"size"`
	}
	if err := json.Unmarshal(r.Corpo, &v); err != nil {
		return nil, err
	}
	if v.Encoding != "base64" {
		return nil, fmt.Errorf("codificação inesperada %q", v.Encoding)
	}
	return decodeB64(v.Conteudo)
}

func (c *cliente) estatisticas() (feitas, freadas int, espera time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.feitas, c.freadas, c.espera
}

func primeiraMsg(b []byte) string {
	var v struct {
		Message string `json:"message"`
		Errors  []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	_ = json.Unmarshal(b, &v)
	if len(v.Errors) > 0 && v.Errors[0].Message != "" {
		return v.Message + ": " + v.Errors[0].Message
	}
	if v.Message != "" {
		return v.Message
	}
	return strings.TrimSpace(string(b[:min(len(b), 160)]))
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
