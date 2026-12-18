package main

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

type ponto struct {
	Tipo  string
	Nome  string
	Valor string
}

func (p ponto) String() string {
	if p.Nome == "" {
		return p.Tipo
	}
	return p.Tipo + ":" + p.Nome
}

type pedido struct {
	Metodo  string
	URL     *url.URL
	Corpo   string
	Headers http.Header
	Cookie  string
	Tipo    string
}

func novoPedido(rawURL, metodo, corpo string, headers []string, cookie string) (*pedido, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("URL inválida: %v", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("URL precisa começar com http:// ou https:// (veio %q)", rawURL)
	}
	p := &pedido{URL: u, Corpo: corpo, Headers: http.Header{}, Cookie: cookie}
	for _, h := range headers {
		k, v, ok := strings.Cut(h, ":")
		if !ok {
			return nil, fmt.Errorf("header sem dois-pontos: %q", h)
		}
		p.Headers.Add(strings.TrimSpace(k), strings.TrimSpace(v))
	}
	p.Metodo = strings.ToUpper(strings.TrimSpace(metodo))
	if p.Metodo == "" {
		if corpo != "" {
			p.Metodo = "POST"
		} else {
			p.Metodo = "GET"
		}
	}
	ct := strings.ToLower(p.Headers.Get("Content-Type"))
	switch {
	case strings.Contains(ct, "json") || jsonCorpoValido(corpo):
		p.Tipo = "json"
	case corpo != "":
		p.Tipo = "form"
		if ct == "" {
			p.Headers.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	return p, nil
}

func (p *pedido) Descobrir() []ponto {
	var out []ponto
	for k, vs := range p.URL.Query() {
		out = append(out, ponto{Tipo: "query", Nome: k, Valor: primeiroValor(vs)})
	}
	switch p.Tipo {
	case "form":
		if vals, err := url.ParseQuery(p.Corpo); err == nil {
			for k, vs := range vals {
				out = append(out, ponto{Tipo: "body", Nome: k, Valor: primeiroValor(vs)})
			}
		}
	case "json":
		for k, v := range camposJSON(p.Corpo) {
			out = append(out, ponto{Tipo: "body", Nome: k, Valor: v})
		}
	}
	for _, c := range lerCookies(p.Cookie) {
		out = append(out, ponto{Tipo: "cookie", Nome: c[0], Valor: c[1]})
	}
	for _, h := range []string{"User-Agent", "Referer", "X-Forwarded-For", "X-Api-Version", "X-Original-Url"} {
		if v := p.Headers.Get(h); v != "" {
			out = append(out, ponto{Tipo: "header", Nome: h, Valor: v})
		}
	}
	if seg := strings.Trim(p.URL.Path, "/"); seg != "" && strings.Contains(seg, "/") {
		out = append(out, ponto{Tipo: "path", Valor: p.URL.Path})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Tipo != out[j].Tipo {
			return ordemTipo(out[i].Tipo) < ordemTipo(out[j].Tipo)
		}
		return out[i].Nome < out[j].Nome
	})
	return out
}

func ordemTipo(t string) int {
	switch t {
	case "query":
		return 0
	case "body":
		return 1
	case "cookie":
		return 2
	case "header":
		return 3
	}
	return 4
}

func (p *pedido) Montar(pt ponto, valor string) (*http.Request, error) {
	u := *p.URL
	corpo := p.Corpo
	cookie := p.Cookie
	headers := p.Headers.Clone()

	switch pt.Tipo {
	case "query":
		q := u.Query()
		q.Set(pt.Nome, valor)
		u.RawQuery = q.Encode()
	case "path":
		u.Path = valor
	case "url":
		u.RawQuery = ""
		u.Path = valor
	case "body":
		switch p.Tipo {
		case "json":
			corpo = trocarJSON(p.Corpo, pt.Nome, valor)
		default:
			vals, err := url.ParseQuery(p.Corpo)
			if err != nil {
				return nil, fmt.Errorf("corpo não é urlencoded: %v", err)
			}
			vals.Set(pt.Nome, valor)
			corpo = vals.Encode()
		}
	case "cookie":
		cookie = trocarCookie(p.Cookie, pt.Nome, valor)
	case "header":
		headers.Set(pt.Nome, valor)
	default:
		return nil, fmt.Errorf("tipo de ponto desconhecido: %q", pt.Tipo)
	}

	var body *strings.Reader
	if corpo != "" {
		body = strings.NewReader(corpo)
	} else {
		body = strings.NewReader("")
	}
	req, err := http.NewRequest(p.Metodo, u.String(), body)
	if err != nil {
		return nil, err
	}
	req.Header = headers
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", agentePadrao)
	}
	return req, nil
}

func (p *pedido) Resolver(pedidos []string) ([]ponto, error) {
	achados := p.Descobrir()
	if len(pedidos) == 0 {
		return nil, fmt.Errorf("nenhum ponto de injeção escolhido — use -inj query:nome (ou -inj auto)")
	}
	indice := map[string]ponto{}
	for _, a := range achados {
		indice[strings.ToLower(a.String())] = a
	}
	var out []ponto
	visto := map[string]bool{}
	for _, s := range pedidos {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if strings.EqualFold(s, "auto") {
			for _, a := range achados {
				if !visto[a.String()] {
					visto[a.String()] = true
					out = append(out, a)
				}
			}
			continue
		}
		tipo, nome, _ := strings.Cut(s, ":")
		tipo = strings.ToLower(strings.TrimSpace(tipo))
		nome = strings.TrimSpace(nome)
		if a, ok := indice[strings.ToLower(s)]; ok {
			if !visto[a.String()] {
				visto[a.String()] = true
				out = append(out, a)
			}
			continue
		}
		switch tipo {
		case "header", "cookie", "path", "url":
			pt := ponto{Tipo: tipo, Nome: nome}
			if !visto[pt.String()] {
				visto[pt.String()] = true
				out = append(out, pt)
			}
		default:
			return nil, fmt.Errorf("ponto %q não existe nesta requisição — os que existem: %s",
				s, listar(achados))
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("nenhum ponto de injeção resolvido; a requisição tem: %s", listar(achados))
	}
	return out, nil
}

func listar(ps []ponto) string {
	if len(ps) == 0 {
		return "(nenhum parâmetro — a URL não tem query, o corpo está vazio)"
	}
	var s []string
	for _, p := range ps {
		s = append(s, p.String())
	}
	return strings.Join(s, ", ")
}

func primeiroValor(vs []string) string {
	if len(vs) == 0 {
		return ""
	}
	return vs[0]
}

func lerCookies(c string) [][2]string {
	var out [][2]string
	for _, par := range strings.Split(c, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(par), "=")
		if !ok || k == "" {
			continue
		}
		out = append(out, [2]string{k, v})
	}
	return out
}

func trocarCookie(c, nome, valor string) string {
	var partes []string
	trocou := false
	for _, par := range strings.Split(c, ";") {
		par = strings.TrimSpace(par)
		if par == "" {
			continue
		}
		k, _, _ := strings.Cut(par, "=")
		if strings.EqualFold(strings.TrimSpace(k), nome) {
			partes = append(partes, nome+"="+valor)
			trocou = true
			continue
		}
		partes = append(partes, par)
	}
	if !trocou {
		partes = append(partes, nome+"="+valor)
	}
	return strings.Join(partes, "; ")
}
