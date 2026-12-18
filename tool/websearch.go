package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

type WebSearch struct {
	BraveKey string
	client   *http.Client
}

func NewWebSearch(braveKey string) *WebSearch {
	return &WebSearch{BraveKey: braveKey, client: &http.Client{Timeout: 25 * time.Second}}
}

type searchResult struct {
	Title   string
	URL     string
	Snippet string
}

func (t *WebSearch) Name() string { return "web_search" }
func (t *WebSearch) Description() string {
	return "Pesquisa na web e devolve título, URL e trecho dos resultados. Use para transformar uma " +
		"PISTA (produto/versão/erro) em fontes — advisories, CVEs, PoCs, documentação. O resultado é " +
		"uma pista a VERIFICAR, nunca uma vulnerabilidade confirmada: confirme disparando no alvo."
}
func (t *WebSearch) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"query":{"type":"string","description":"A consulta (ex.: 'SimpleHTTP 0.6 Python path traversal CVE')."}},"required":["query"]}`)
}

func (t *WebSearch) Run(ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Query string `json:"query"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", err
	}
	if strings.TrimSpace(a.Query) == "" {
		return "", fmt.Errorf("query vazia")
	}

	var (
		results []searchResult
		err     error
		backend string
	)
	if t.BraveKey != "" {
		backend = "brave"
		results, err = t.brave(ctx, a.Query)
	} else {
		backend = "duckduckgo"
		results, err = t.ddg(ctx, a.Query)
	}
	if err != nil {
		return "", fmt.Errorf("busca (%s) falhou: %w. Dica: defina BRAVE_API_KEY para um backend estável, ou use http_request/bash para abrir uma URL que você já conheça", backend, err)
	}
	if len(results) == 0 {
		return fmt.Sprintf("(sem resultados para %q via %s)", a.Query, backend), nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "resultados (%s) para %q:\n", backend, a.Query)
	for i, r := range results {
		fmt.Fprintf(&b, "%d. %s\n   %s\n", i+1, r.Title, r.URL)
		if r.Snippet != "" {
			fmt.Fprintf(&b, "   %s\n", r.Snippet)
		}
	}
	return b.String(), nil
}

func (t *WebSearch) brave(ctx context.Context, query string) ([]searchResult, error) {
	u := "https://api.search.brave.com/res/v1/web/search?count=6&q=" + url.QueryEscape(query)
	req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Subscription-Token", t.BraveKey)
	resp, err := t.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Web struct {
			Results []struct {
				Title       string `json:"title"`
				URL         string `json:"url"`
				Description string `json:"description"`
			} `json:"results"`
		} `json:"web"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, err
	}
	var out []searchResult
	for _, r := range parsed.Web.Results {
		out = append(out, searchResult{Title: cleanText(r.Title), URL: r.URL, Snippet: cleanText(r.Description)})
	}
	return out, nil
}

func (t *WebSearch) ddg(ctx context.Context, query string) ([]searchResult, error) {
	u := "https://html.duckduckgo.com/html/?q=" + url.QueryEscape(query)
	req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Cangaceiro/1.0)")
	resp, err := t.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	return parseDDG(string(body)), nil
}

var (
	reResultA = regexp.MustCompile(`(?s)class="result__a"[^>]*href="([^"]+)"[^>]*>(.*?)</a>`)
	reSnippet = regexp.MustCompile(`(?s)class="result__snippet"[^>]*>(.*?)</a>`)
	reTags    = regexp.MustCompile(`<[^>]+>`)
)

func parseDDG(body string) []searchResult {
	links := reResultA.FindAllStringSubmatch(body, -1)
	snips := reSnippet.FindAllStringSubmatch(body, -1)
	var out []searchResult
	for i, m := range links {
		if i >= 6 {
			break
		}
		r := searchResult{URL: decodeDDGHref(m[1]), Title: cleanText(m[2])}
		if i < len(snips) {
			r.Snippet = cleanText(snips[i][1])
		}
		out = append(out, r)
	}
	return out
}

func decodeDDGHref(href string) string {
	if strings.Contains(href, "uddg=") {
		if u, err := url.Parse("https:" + strings.TrimPrefix(href, "//")); err == nil {
			if real := u.Query().Get("uddg"); real != "" {
				return real
			}
		}
		if idx := strings.Index(href, "uddg="); idx >= 0 {
			if dec, err := url.QueryUnescape(href[idx+5:]); err == nil {
				return strings.SplitN(dec, "&", 2)[0]
			}
		}
	}
	if strings.HasPrefix(href, "//") {
		return "https:" + href
	}
	return href
}

func cleanText(s string) string {
	s = reTags.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	return strings.TrimSpace(strings.Join(strings.Fields(s), " "))
}
