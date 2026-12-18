package main

import (
	"context"
	"net/http"
	"net/url"
	"strings"
)

func (c *cliente) requisitarBruto(ctx context.Context, metodo, u, contentType, corpo string) ([]byte, int, error) {
	var r *strings.Reader
	if corpo != "" {
		r = strings.NewReader(corpo)
	} else {
		r = strings.NewReader("")
	}
	req, err := http.NewRequestWithContext(ctx, metodo, u, r)
	if err != nil {
		return nil, 0, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", ferramenta+"/"+versao)
	if c.cookie != "" {
		req.Header.Set("Cookie", c.cookie)
	}
	for _, h := range c.headers {
		if k, v, ok := strings.Cut(h, ":"); ok {
			req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b := make([]byte, 0, 4096)
	buf := make([]byte, 4096)
	for {
		n, e := resp.Body.Read(buf)
		b = append(b, buf[:n]...)
		if len(b) > 1<<20 || e != nil {
			break
		}
	}
	return b, resp.StatusCode, nil
}

func temTypename(b []byte) bool {
	return strings.Contains(string(b), `"__typename"`) || strings.Contains(string(b), `"Query"`)
}

func superficieExtra(ctx context.Context, c *cliente, ep string) {
	lote := `[{"query":"{__typename}"},{"query":"{__typename}"}]`
	if b, st, err := c.requisitarBruto(ctx, http.MethodPost, ep, "application/json", lote); err == nil && st < 500 {
		s := strings.TrimSpace(string(b))
		if strings.HasPrefix(s, "[") && strings.Count(s, `"data"`) >= 2 {
			emite(map[string]any{"kind": "finding", "ftype": "graphql-batching", "sev": "med",
				"url": ep, "title": "GraphQL aceita batching por array",
				"detail": "o endpoint executou um ARRAY de operações num único pedido HTTP. Isso burla " +
					"rate-limit e bloqueio por tentativa: um pedido carrega centenas de logins/OTPs. Aponte " +
					"o lote para o mutation de login/verificação e conte as respostas.",
				"cmds": []string{`curl -s ` + ep + ` -H 'Content-Type: application/json' -d '` + lote + `'`}})
		}
	}

	q := "{__typename}"
	getURL := ep
	if strings.Contains(getURL, "?") {
		getURL += "&query=" + url.QueryEscape(q)
	} else {
		getURL += "?query=" + url.QueryEscape(q)
	}
	if b, st, err := c.requisitarBruto(ctx, http.MethodGet, getURL, "", ""); err == nil && st < 500 && temTypename(b) {
		emite(map[string]any{"kind": "finding", "ftype": "graphql-csrf-get", "sev": "med",
			"url": ep, "title": "GraphQL executa consulta por GET (?query=)",
			"detail": "o endpoint respondeu a `GET ?query=`: se ele também aceita mutação por GET, uma página " +
				"externa dispara a mutação com os cookies da vítima e sem token de CSRF (nenhum preflight de CORS). " +
				"Confirme com um mutation idempotente de teste.",
			"cmds": []string{`curl -s '` + getURL + `'`}})
	}
	for _, ct := range []struct{ tipo, corpo string }{
		{"application/x-www-form-urlencoded", "query=" + url.QueryEscape(q)},
		{"text/plain", `{"query":"` + q + `"}`},
	} {
		if b, st, err := c.requisitarBruto(ctx, http.MethodPost, ep, ct.tipo, ct.corpo); err == nil && st < 500 && temTypename(b) {
			emite(map[string]any{"kind": "finding", "ftype": "graphql-csrf-content-type", "sev": "med",
				"url": ep, "title": "GraphQL aceita content-type '" + ct.tipo + "'",
				"detail": "o endpoint executou a consulta enviada como `" + ct.tipo + "`, um content-type 'simples' " +
					"que o navegador manda sem preflight de CORS. Uma mutação por esse canal é CSRF: exija " +
					"`application/json` e um token anti-CSRF.",
				"cmds": []string{`curl -s ` + ep + ` -H 'Content-Type: ` + ct.tipo + `' -d '` + ct.corpo + `'`}})
		}
	}
}
