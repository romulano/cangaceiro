package main

import (
	"regexp"
	"strings"
)

var fontes = []string{
	"location.hash", "location.search", "location.href", "location.pathname",
	"document.URL", "document.documentURI", "document.baseURI", "document.referrer",
	"window.name", "history.state",
	"localStorage", "sessionStorage",
	"postMessage",
}

var sinks = []struct{ nome, porque string }{
	{"innerHTML", "escreve HTML: uma tag com handler executa"},
	{"outerHTML", "escreve HTML: uma tag com handler executa"},
	{"insertAdjacentHTML", "escreve HTML: uma tag com handler executa"},
	{"document.write", "escreve HTML no fluxo do documento"},
	{"document.writeln", "escreve HTML no fluxo do documento"},
	{"eval", "executa a string como código"},
	{"setTimeout", "executa a string como código quando o argumento é string"},
	{"setInterval", "executa a string como código quando o argumento é string"},
	{"Function", "compila a string como código"},
	{"execScript", "executa a string como código"},
	{"$(", "jQuery: uma string com HTML vira nó e executa"},
	{".html(", "jQuery: escreve HTML"},
	{"srcdoc", "documento embutido, com o mesmo poder do innerHTML"},
	{"location.assign", "navegação: aceita javascript:"},
	{"location.replace", "navegação: aceita javascript:"},
}

type achadoDOM struct {
	Arquivo string
	Linha   int
	Fonte   string
	Sink    string
	Porque  string
	Trecho  string
}

var (
	reScriptInline = regexp.MustCompile(`(?is)<script(?:\s[^>]*)?>(.*?)</script>`)
	reScriptSrc    = regexp.MustCompile(`(?i)<script[^>]+src\s*=\s*["']([^"']+)["']`)
)

func scriptsInline(html string) []string {
	var out []string
	for _, m := range reScriptInline.FindAllStringSubmatch(html, -1) {
		if s := strings.TrimSpace(m[1]); s != "" {
			out = append(out, m[1])
		}
	}
	return out
}

func scriptsExternos(html string) []string {
	var out []string
	for _, m := range reScriptSrc.FindAllStringSubmatch(html, -1) {
		out = append(out, m[1])
	}
	return out
}

func analisarJS(arquivo, js string) []achadoDOM {
	var out []achadoDOM
	for i, linha := range strings.Split(js, "\n") {
		if len(linha) > 4000 {
			continue
		}
		var achouFonte string
		for _, f := range fontes {
			if strings.Contains(linha, f) {
				achouFonte = f
				break
			}
		}
		if achouFonte == "" {
			continue
		}
		for _, s := range sinks {
			if !strings.Contains(linha, s.nome) {
				continue
			}
			out = append(out, achadoDOM{
				Arquivo: arquivo, Linha: i + 1, Fonte: achouFonte,
				Sink: s.nome, Porque: s.porque, Trecho: cortar(strings.TrimSpace(linha), 200),
			})
			break
		}
	}
	return out
}

func linhasMinificadas(js string) int {
	n := 0
	for _, l := range strings.Split(js, "\n") {
		if len(l) > 4000 {
			n++
		}
	}
	return n
}
