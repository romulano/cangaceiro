package main

import (
	"net/url"
	"strings"
)

// hostEfetivo devolve o host para onde o Location realmente leva um navegador e
// uma etiqueta de COMO foi obtido. Resolve relativo contra a base; cobre os
// truques clássicos (//host, https:/host, \/\/host, backslash) que o url.Parse
// padrão não normaliza igual ao navegador.
func hostEfetivo(location string, base *url.URL) (host, via string) {
	raw := strings.TrimSpace(location)
	if raw == "" {
		return "", ""
	}
	// 1) parse direto; se já trouxe host absoluto, é a resposta confiável
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return strings.ToLower(u.Hostname()), "Location absoluto"
	}
	// 2) navegadores tratam \ como /. NÃO decodificamos %2f: o navegador não o
	// trata como barra estrutural, então um "host" que só aparece depois de
	// decodificar %2f NÃO é um redirect real (evita falso-positivo).
	norm := strings.ReplaceAll(raw, "\\", "/")
	// esquema:/host -> esquema://host (uma barra só). ':/' é ASCII, logo o índice
	// calculado aqui vale em norm (corrige panic quando ToLower mudava o nº de
	// bytes); só trata como esquema quando o ':' vem antes de qualquer '/'.
	if i := strings.Index(norm, ":/"); i >= 0 && i+2 < len(norm) && norm[i+2] != '/' &&
		strings.IndexByte(norm[:i], '/') == -1 {
		norm = norm[:i+2] + "/" + norm[i+2:]
	}
	// tenta de novo se algo mudou
	if norm != raw {
		if u, err := url.Parse(norm); err == nil && u.Host != "" {
			return strings.ToLower(u.Hostname()), "Location normalizado"
		}
	}
	// 3) scheme-relative //host/...
	if strings.HasPrefix(norm, "//") {
		h := primeiroSegmento(norm[2:])
		if h != "" {
			return hostDe(h), "scheme-relative //"
		}
	}
	// 4) resolve relativo contra a base: se ficou no mesmo host, não é redirect externo
	if ref, err := url.Parse(raw); err == nil {
		res := base.ResolveReference(ref)
		if res.Host != "" {
			return strings.ToLower(res.Hostname()), "resolvido contra a base"
		}
	}
	return "", ""
}

func primeiroSegmento(s string) string {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '/', '?', '#', '\\':
			return s[:i]
		}
	}
	return s
}

// hostDe tira userinfo e porta de um authority
func hostDe(authority string) string {
	a := authority
	if i := strings.LastIndex(a, "@"); i >= 0 {
		a = a[i+1:]
	}
	if i := strings.IndexByte(a, ':'); i >= 0 {
		a = a[:i]
	}
	return strings.ToLower(a)
}

// hostBate casa o host observado com o canário (igual ou subdomínio do canário)
func hostBate(host, canary string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	canary = strings.TrimSuffix(strings.ToLower(canary), ".")
	if host == "" || canary == "" {
		return false
	}
	return host == canary || strings.HasSuffix(host, "."+canary)
}
