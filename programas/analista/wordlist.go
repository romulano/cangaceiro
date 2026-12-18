package main

import (
	"fmt"
	"regexp"
	"strings"
)

const (
	maxWordlistsPorResposta = 3
	maxTrocasPorResposta    = 3
	maxPalavrasPorLista     = 5000
	maxListasPorTroca       = 6
)

var nomeWordlist = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)

var listasTrocaveis = map[string]string{
	"dirfuzz":   "caminhos e arquivos web",
	"vhostfuzz": "nomes de subdomínio",
	"hashcrack": "senhas candidatas (quebra offline)",
	"wpcrack":   "senhas candidatas (quebra offline)",
}

type Wordlist struct {
	Nome     string   `json:"nome"`
	Palavras []string `json:"palavras"`
	Porque   string   `json:"porque"`
}

type TrocaWordlist struct {
	Ferramenta string   `json:"ferramenta"`
	Listas     []string `json:"listas"`
	Modo       string   `json:"modo,omitempty"`
	Porque     string   `json:"porque"`
}

func ouSubstituir(modo string) string {
	if strings.TrimSpace(modo) == "" {
		return "substituir"
	}
	return strings.ToLower(strings.TrimSpace(modo))
}

func refListaValida(ref string) bool {
	switch {
	case strings.HasPrefix(ref, "ia:"):
		return nomeWordlist.MatchString(strings.TrimPrefix(ref, "ia:"))
	case strings.HasPrefix(ref, "seclists:"):
		rel := strings.TrimPrefix(ref, "seclists:")
		return rel != "" && !strings.HasPrefix(rel, "/") && !strings.Contains(rel, "..")
	}
	return false
}

func (a *Analista) wordlistsValidas(in []Wordlist) []Wordlist {
	var out []Wordlist
	for _, w := range in {
		w.Nome = strings.ToLower(strings.TrimSpace(w.Nome))
		w.Porque = strings.TrimSpace(w.Porque)
		if len(out) >= maxWordlistsPorResposta {
			a.saida.Recusa("(wordlist)", nil, fmt.Sprintf("mais de %d listas numa resposta; o excedente foi descartado", maxWordlistsPorResposta))
			break
		}
		if !nomeWordlist.MatchString(w.Nome) {
			a.saida.Recusa("(wordlist)", nil, fmt.Sprintf("nome de lista inválido %q (a-z, 0-9, - e _, até 40)", w.Nome))
			continue
		}
		var palavras []string
		for _, p := range w.Palavras {
			if p = strings.TrimSpace(p); p != "" {
				palavras = append(palavras, p)
			}
		}
		if len(palavras) == 0 {
			a.saida.Recusa("(wordlist)", nil, fmt.Sprintf("lista %q sem palavras", w.Nome))
			continue
		}
		if len(palavras) > maxPalavrasPorLista {
			palavras = palavras[:maxPalavrasPorLista]
		}
		if w.Porque == "" {
			a.saida.Recusa("(wordlist)", nil, fmt.Sprintf("lista %q sem motivo — a trilha precisa dizer de onde vieram as palavras", w.Nome))
			continue
		}
		w.Palavras = palavras
		out = append(out, w)
	}
	return out
}

func (a *Analista) trocasValidas(in []TrocaWordlist) []TrocaWordlist {
	var out []TrocaWordlist
	for _, t := range in {
		t.Ferramenta = strings.ToLower(strings.TrimSpace(t.Ferramenta))
		t.Porque = strings.TrimSpace(t.Porque)
		t.Modo = ouSubstituir(t.Modo)
		if len(out) >= maxTrocasPorResposta {
			a.saida.Recusa("(trocar_wordlist)", nil, fmt.Sprintf("mais de %d trocas numa resposta; o excedente foi descartado", maxTrocasPorResposta))
			break
		}
		if _, ok := listasTrocaveis[t.Ferramenta]; !ok {
			a.saida.Recusa("(trocar_wordlist)", t.Listas, fmt.Sprintf("a lista de %q não é trocável", t.Ferramenta))
			continue
		}
		if t.Modo != "substituir" && t.Modo != "acrescentar" {
			a.saida.Recusa("(trocar_wordlist)", t.Listas, fmt.Sprintf("modo %q desconhecido (substituir|acrescentar)", t.Modo))
			continue
		}
		if len(t.Listas) == 0 || len(t.Listas) > maxListasPorTroca {
			a.saida.Recusa("(trocar_wordlist)", t.Listas, fmt.Sprintf("a troca precisa de 1 a %d listas", maxListasPorTroca))
			continue
		}
		ok := true
		for _, l := range t.Listas {
			if !refListaValida(strings.TrimSpace(l)) {
				a.saida.Recusa("(trocar_wordlist)", t.Listas, fmt.Sprintf("lista %q: use ia:<nome> ou seclists:<caminho relativo>", l))
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		if t.Porque == "" {
			a.saida.Recusa("(trocar_wordlist)", t.Listas, "troca sem motivo")
			continue
		}
		out = append(out, t)
	}
	return out
}

func blocoWordlists() string {
	return `SOBRE WORDLISTS — você pode TROCAR a lista em uso e CRIAR uma nova

A lista que o motor usa veio de um JSON escrito antes de conhecer o alvo. Se
ela não serve a ESTE alvo, troque; se o alvo sugere palavras que nenhuma lista
pronta tem, escreva a sua. Exemplos de quando vale:

  - a base é uma API (/api/v2/, JSON, swagger): troque a lista de diretório por
    seclists:Discovery/Web-Content/api/api-endpoints.txt ou por uma sua;
  - o bundle JS, o robots.txt, o sitemap ou um comentário citam rotas, nomes de
    arquivo ou subdomínios: ponha-os numa lista sua;
  - há hash para quebrar e o site tem nomes, produtos, datas e o nome da
    máquina: monte senhas candidatas a partir deles (variações com ano, !, 123);
  - a tecnologia é conhecida (Tomcat, Spring, WordPress, IIS): use a lista do
    seclists específica dela.

Referências de lista (valem em "args" de qualquer ação e em "listas" da troca):
  ia:<nome>              uma lista que você criou ("wordlists")
  seclists:<caminho>     qualquer lista do SecLists, caminho relativo à raiz
                         dele (ex.: seclists:Discovery/Web-Content/common.txt)
Caminho absoluto fora do seclists e da pasta da corrida é recusado.

Para CRIAR:
  "wordlists": [{"nome": "rotas-bundle", "palavras": ["api/v2/export", "admin/backup"],
                 "porque": "rotas citadas em /static/js/main.4f2a.js"}]
  nome: a-z, 0-9, - e _ (até 40). Até 5000 palavras, uma por item, sem a URL
  base. No máximo 3 listas por resposta. Recriar com o mesmo nome substitui.

Para TROCAR a lista que as regras do motor usam daqui em diante:
  "trocar_wordlist": [{"ferramenta": "dirfuzz", "modo": "substituir",
                       "listas": ["ia:rotas-bundle", "seclists:Discovery/Web-Content/api/api-endpoints.txt"],
                       "porque": "a base é uma API REST; a raft-medium só devolveu 404"}]
  ferramentas trocáveis: ` + strings.Join(trocaveisOrdenadas(), "; ") + `
  modo: "substituir" (só as suas) ou "acrescentar" (as suas somadas às atuais).
  A troca vale para as PRÓXIMAS ações das regras. Para refazer agora uma
  varredura que já rodou, ponha também a ação em "acoes" com "-w ia:<nome>".

A lista vai ao alvo como requisições: lista maior não é lista melhor. Prefira a
curta e específica do alvo à genérica de cem mil linhas.
`
}

func trocaveisOrdenadas() []string {
	out := make([]string, 0, len(listasTrocaveis))
	for _, f := range []string{"dirfuzz", "vhostfuzz", "hashcrack", "wpcrack"} {
		out = append(out, f+" ("+listasTrocaveis[f]+")")
	}
	return out
}
