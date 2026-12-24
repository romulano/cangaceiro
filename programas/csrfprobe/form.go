package main

import (
	"regexp"
	"strings"
)

type form struct {
	action    string
	metodo    string
	campos    map[string]string // name -> value (inputs/selects/textareas simples)
	tokenNome string            // nome do campo anti-CSRF, se houver
}

var (
	reForm  = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	reInput = regexp.MustCompile(`(?is)<(?:input|textarea|select)\b([^>]*?)/?>`)
	reAttr  = regexp.MustCompile(`(?is)([a-zA-Z_:][\w:.-]*)\s*=\s*("([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+))`)
)

// nomes de campo que indicam token anti-CSRF
var tokensCSRF = []string{
	"csrf", "xsrf", "_token", "authenticity_token", "csrfmiddlewaretoken",
	"__requestverificationtoken", "nonce", "csrf_token", "csrftoken",
	"anti-forgery", "antiforgery", "requestverificationtoken", "_csrf",
}

func extraiForms(html string) []form {
	var out []form
	for _, m := range reForm.FindAllStringSubmatch(html, -1) {
		attrs := parseAttrs(m[1])
		f := form{
			action: attrs["action"],
			metodo: strings.ToUpper(strings.TrimSpace(attrs["method"])),
			campos: map[string]string{},
		}
		if f.metodo == "" {
			f.metodo = "GET"
		}
		for _, im := range reInput.FindAllStringSubmatch(m[2], -1) {
			ia := parseAttrs(im[1])
			nome := ia["name"]
			if nome == "" {
				continue
			}
			if strings.EqualFold(ia["type"], "submit") || strings.EqualFold(ia["type"], "button") {
				continue
			}
			f.campos[nome] = ia["value"]
			if f.tokenNome == "" && ehTokenCSRF(nome, ia["type"]) {
				f.tokenNome = nome
			}
		}
		out = append(out, f)
	}
	return out
}

func parseAttrs(s string) map[string]string {
	attrs := map[string]string{}
	for _, a := range reAttr.FindAllStringSubmatch(s, -1) {
		nome := strings.ToLower(a[1])
		val := a[3]
		if val == "" {
			val = a[4]
		}
		if val == "" {
			val = a[5]
		}
		if _, existe := attrs[nome]; !existe {
			attrs[nome] = val
		}
	}
	return attrs
}

func ehTokenCSRF(nome, tipo string) bool {
	n := strings.ToLower(strings.TrimSpace(nome))
	for _, t := range tokensCSRF {
		if strings.Contains(n, t) {
			return true
		}
	}
	return false
}
