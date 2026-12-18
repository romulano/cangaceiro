package main

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

var (
	reScriptSrc  = regexp.MustCompile(`(?i)<script[^>]+src\s*=\s*["']([^"']+)["']`)
	reLinkModulo = regexp.MustCompile(`(?i)<link[^>]+href\s*=\s*["']([^"']+\.m?js)["']`)
)

type Descoberta struct {
	Instancia string
	Chave     string
	Papel     string
	Origem    string
	Arquivos  []string
}

func autodetectar(ctx context.Context, c *cliente, o *opcoes) Descoberta {
	const maxArquivos = 14
	var d Descoberta

	status, raiz, err := lootBaixar(ctx, c, c.base+"/")
	if err != nil || strings.TrimSpace(raiz) == "" {
		emitLog("warn", fmt.Sprintf("autodetect: a raiz de %s não respondeu (%d)", c.base, status))
		return d
	}
	d.Arquivos = append(d.Arquivos, c.base+"/")
	considerar(&d, c.base+"/", raiz)

	vistos := map[string]bool{}
	for _, ref := range referenciasDeScript(raiz) {
		if len(d.Arquivos) >= maxArquivos || ctx.Err() != nil {
			break
		}
		u := absoluto(c.base, ref)
		if u == "" || vistos[u] {
			continue
		}
		vistos[u] = true
		st, corpo, err := lootBaixar(ctx, c, u)
		if err != nil || st != http.StatusOK || strings.TrimSpace(corpo) == "" {
			continue
		}
		d.Arquivos = append(d.Arquivos, u)
		considerar(&d, u, corpo)
	}

	if d.Instancia == "" && d.Chave == "" {
		info("autodetect: %d arquivo(s) lidos, nenhuma instância Supabase citada", len(d.Arquivos))
		return d
	}

	info("autodetect: %d arquivo(s) lidos → instância %s, chave %s",
		len(d.Arquivos), orDesconhecido(d.Instancia), orDesconhecido(d.Papel))

	if d.Papel == "service_role" {
		achado("crit", "supabase-service-role-no-front",
			"chave service_role publicada no front-end",
			"esta chave BYPASSA a Row Level Security e dá acesso administrativo ao banco. Está num "+
				"arquivo entregue a todo visitante ("+d.Origem+"). A rotação é a primeira ação; "+
				"auditar o que foi feito com ela é a segunda.", d.Origem)
	}
	if d.Instancia != "" {
		achado("med", "supabase-exposto",
			"instância Supabase descoberta no front-end: "+d.Instancia,
			fmt.Sprintf("lida em %s. O front-end fala DIRETO com o banco: a chave publicada ali é a "+
				"autorização, e o que separa um visitante da tabela é só a Row Level Security. "+
				"Arquivos analisados: %s", d.Origem, strings.Join(d.Arquivos, " ")),
			d.Instancia)
	}
	return d
}

func considerar(d *Descoberta, origem, corpo string) {
	urls, chaves := extrairDoTexto(corpo)
	if d.Instancia == "" && len(urls) > 0 {
		d.Instancia = urls[0]
		d.Origem = origem
	}
	for _, k := range chaves {
		ch := lerChave(k)
		if d.Chave != "" && d.Papel == "service_role" && ch.Papel != "service_role" {
			continue
		}
		if d.Chave == "" || ch.Papel == "service_role" {
			d.Chave, d.Papel, d.Origem = k, ch.Papel, origem
		}
	}
}

func referenciasDeScript(html string) []string {
	var out []string
	visto := map[string]bool{}
	for _, re := range []*regexp.Regexp{reScriptSrc, reLinkModulo} {
		for _, m := range re.FindAllStringSubmatch(html, -1) {
			src := strings.TrimSpace(m[1])
			if src == "" || strings.HasPrefix(src, "data:") || visto[src] {
				continue
			}
			visto[src] = true
			out = append(out, src)
		}
	}
	return out
}

func absoluto(base, ref string) string {
	switch {
	case strings.HasPrefix(ref, "http://"), strings.HasPrefix(ref, "https://"):
		if strings.HasPrefix(ref, base) {
			return ref
		}
		return ""
	case strings.HasPrefix(ref, "//"):
		return ""
	case strings.HasPrefix(ref, "/"):
		return base + ref
	default:
		return base + "/" + strings.TrimPrefix(ref, "./")
	}
}

func lootBaixar(ctx context.Context, c *cliente, url string) (int, string, error) {
	limpo := *c
	limpo.key, limpo.bearer = "", ""
	limpo.base = ""
	r, err := limpo.req(ctx, "GET", url, nil, nil)
	if err != nil {
		return 0, "", err
	}
	return r.Status, r.Corpo, nil
}
