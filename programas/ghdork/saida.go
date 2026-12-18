package main

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

func saidaLegivel() bool { return !jsonOut }

func linha(s string) {
	if saidaLegivel() {
		fmt.Println(s)
	}
}

func cab(o *opcoes, temToken bool) {
	if !saidaLegivel() {
		return
	}
	fmt.Printf("%s %s — busca no GitHub por chave, repositório e palavra\n", toolName, versao)
	var modos []string
	if o.chave {
		modos = append(modos, fmt.Sprintf("chave (%d padrões do catálogo)", len(catalogo)))
	}
	if len(o.padroes) > 0 {
		modos = append(modos, fmt.Sprintf("%d padrão(ões) seu(s)", len(o.padroes)))
	}
	if len(o.palavras) > 0 {
		modos = append(modos, "palavra em nome e em conteúdo")
	}
	if o.projeto != "" || len(o.repos) > 0 {
		modos = append(modos, "repositório")
	}
	fmt.Printf("modos  : %s\n", strings.Join(modos, " · "))
	fmt.Printf("token  : %s\n", seTem(temToken))
	fmt.Printf("limites: %d req/min na busca de código, %d nas demais, teto de %d resultados por consulta (do GitHub)\n",
		limiteCodigoPorMin, limiteOutrosPorMin, tetoResultados)
	if !o.semVerif {
		fmt.Println("verificação: LIGADA — uma requisição read-only de identidade por chave")
	} else {
		fmt.Println("verificação: desligada (-sem-verificar) — todo achado sai NÃO VERIFICÁVEL")
	}
	fmt.Println()
}

func seTem(b bool) string {
	if b {
		return "presente"
	}
	return "AUSENTE — a busca de código vai falhar com 401"
}

func imprimirAchado(a Achado) {
	if !saidaLegivel() {
		return
	}
	marca := map[string]string{"VIVA": "[VIVA]", "MORTA": "[morta]", "NAO VERIFICAVEL": "[?]"}[a.Veredito]
	fmt.Printf("\n%s %s — %s\n", marca, a.Provedor, a.Repo+"/"+a.Path+":"+fmt.Sprint(a.Linha))
	fmt.Printf("  valor   : %s\n", a.Valor)
	fmt.Printf("  veredito: %s — %s\n", a.Veredito, a.Detalhe)
	fmt.Printf("  url     : %s\n", a.URL)
	if t := strings.TrimSpace(a.Trecho); t != "" {
		if len(t) > 160 {
			t = t[:160] + "…"
		}
		fmt.Printf("  trecho  : %s\n", t)
	}
}

func (e *execucao) relatorio() (int, error) {
	viva, morta, nv := 0, 0, 0
	for _, a := range e.achados {
		switch Veredito(a.Veredito) {
		case VIVA:
			viva++
		case MORTA:
			morta++
		default:
			nv++
		}
	}

	if e.o.saida != "" {
		if err := e.gravar(); err != nil {
			return len(e.achados), err
		}
	}

	feitas, freadas, espera := e.cl.estatisticas()

	if saidaLegivel() {
		fmt.Printf("\n%s\n", strings.Repeat("─", 72))
		fmt.Printf("achados : %d  (VIVA %d · morta %d · não verificável %d)\n",
			len(e.achados), viva, morta, nv)
		fmt.Printf("consultas: %d · requisições ao GitHub: %d", e.consultas, feitas)
		if freadas > 0 {
			fmt.Printf(" · recuei %dx por limite de taxa (%s parado)", freadas, espera.Round(1e9))
		}
		fmt.Println()

		if len(e.recusas) > 0 {
			fmt.Println("\nrecusados (casaram o formato, não são segredo):")
			var ks []string
			for k := range e.recusas {
				ks = append(ks, k)
			}
			sort.Strings(ks)
			for _, k := range ks {
				fmt.Printf("  %-26s %d\n", k, e.recusas[k])
			}
		}
	}

	e.naoTestado("o índice do GitHub cobre SÓ o branch padrão — nada em outro branch foi olhado")
	e.naoTestado("o índice do GitHub cobre SÓ arquivos menores que 384 KB")
	e.naoTestado("o índice do GitHub cobre SÓ repositórios com atividade no último ano")
	e.naoTestado("o histórico de commits NÃO é indexado: segredo apagado num commit posterior não aparece aqui (isso é trabalho de gitleaks/trufflehog num clone)")
	e.naoTestado("repositório privado e gist não entram na busca de código da API")

	if saidaLegivel() {
		fmt.Println("\nO QUE NÃO FOI TESTADO — e por que \"nada encontrado\" não é \"está limpo\":")
		for _, s := range e.naoTest {
			fmt.Printf("  · %s\n", s)
		}
		if e.o.semVerif {
			fmt.Println("  · liveness de TODAS as chaves: -sem-verificar estava ligada")
		}
		if e.o.saida != "" {
			fmt.Printf("\nachados gravados em %s (0600) — com o valor por extenso\n", e.o.saida)
		}
	}
	emit("cobertura", evt{
		"alvo": "indice-github", "testados": e.consultas, "nao_testados": len(e.naoTest),
		"motivo":  "limites documentados do índice de código do GitHub e tetos desta execução",
		"oraculo": "valido",
	})
	return len(e.achados), nil
}

func (e *execucao) gravar() error {
	f, err := os.OpenFile(e.o.saida, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	fmt.Fprintf(f, "# %s %s — achados com valor por extenso\n", toolName, versao)
	fmt.Fprintf(f, "# arquivo em 0600: isso é higiene de permissão, não ocultamento.\n\n")
	for _, a := range e.achados {
		fmt.Fprintf(f, "%s\t%s\t%s/%s:%d\t%s\t%s\t%s\n",
			a.Veredito, a.Provedor, a.Repo, a.Path, a.Linha, a.Valor, a.Detalhe, a.URL)
	}
	return nil
}

func ajuda() {
	fmt.Fprint(os.Stderr, `ghdork `+versao+` — busca no GitHub por CHAVE, por REPOSITÓRIO e por PALAVRA

Três modos, e eles se combinam:

  CHAVE        catálogo embutido de padrões de alta confiança (AWS, Google, os
               LLM todos, GitHub, Stripe, Slack, npm…), mais o padrão que você
               passar em -padrao. O valor sai POR EXTENSO, e cada chave é
               VERIFICADA: uma requisição read-only de identidade, e o veredito.
  REPOSITÓRIO  -repo owner/nome (repetível) ou -projeto <nome>, que procura
               repositórios cujo NOME casa e varre os que achar.
  PALAVRA      -palavra <termo> busca nos DOIS lugares, porque são duas APIs
               diferentes: no nome do repositório (/search/repositories in:name)
               e dentro dos arquivos (/search/code in:file). O relatório diz
               qual dos dois achou o quê.

USO
  ghdork -chave -org <organizacao>
  ghdork -palavra <termo> [-chave] [-org … | -repo …]
  ghdork -projeto <nome> -chave

FLAGS
  -chave              liga o catálogo embutido de padrões de chave
  -padrao <re>        padrão seu, em regexp de Go. Repetível; @arquivo lê uma por linha
  -repo <owner/nome>  repositório específico. Repetível
  -projeto <nome>     procura repositórios pelo NOME e varre os que achar
  -palavra <termo>    procura no nome do repositório E dentro dos arquivos. Repetível
  -org <org>          restringe tudo a uma organização
  -user <login>       restringe tudo a um usuário
  -ext <ext>          só arquivos com esta extensão      -lang <l>  só esta linguagem
  -arquivo <nome>     só arquivos com este nome (filename:)
  -max <n>            teto de resultados por consulta (padrão 100; o GitHub corta em 1000)
  -max-req <n>        teto de requisições da execução inteira (padrão 200)
  -sem-verificar      não checa se as chaves estão vivas (por padrão CHECA)
  -token <t>          token do GitHub. Sem ele: $GITHUB_TOKEN, $GH_TOKEN, e por
                      fim o do gh CLI. A busca de CÓDIGO exige token — sem um, dá 401
  -o <arquivo>        grava os achados (0600), com o valor por extenso
  -c <n>              downloads/verificações em paralelo (padrão 4)
  -api <url>          base da API (padrão https://api.github.com; para GitHub Enterprise)
  -json               NDJSON em stdout, conforme ../EVENTOS.md
  -v                  mostra cada repositório e cada recusa, com o motivo
  -h                  esta ajuda

VERIFICAÇÃO
  Ligada por padrão. UMA requisição read-only de identidade por chave, e três
  vereditos, sempre impressos:

    VIVA              com o que a resposta revelou. Na AWS, conta e ARN — a prova
                      de impacto mais forte que cabe num relatório
    morta             com o status e o erro que o provedor devolveu
    NÃO VERIFICÁVEL   não há checagem read-only conhecida para aquele provedor, ou
                      falta o par (um AKIA sem o secret não pode ser assinado).
                      Isto NUNCA é contado como morta e NUNCA é omitido

  A credencial de terceiro serve para essa única checagem e nada além: nada de
  listar recurso, ler dado, gastar ou escrever.

LIMITES DO GITHUB QUE MUDAM O RESULTADO
  busca de código   10 req/min, E EXIGE AUTENTICAÇÃO
  demais buscas     30 req/min autenticado, 10 sem token
  toda busca        teto de 1.000 resultados, 100 por página
  índice de código  só o branch padrão, só arquivos < 384 KB, só repositório com
                    atividade no último ano; histórico de commit NÃO é indexado

EXEMPLOS
  # tudo que a organização do alvo expôs, com as chaves verificadas
  ghdork -chave -org acme-corp -o evid/acme.txt

  # a palavra "acme" no nome do repositório e dentro dos arquivos
  ghdork -palavra acme -v

  # um repositório específico, com um padrão interno do alvo
  ghdork -repo acme-corp/api -padrao 'ACME_[A-Z]{3}_[0-9a-f]{32}' -chave

  # só listar, sem tocar em provedor nenhum
  ghdork -chave -org acme-corp -sem-verificar -json > achados.ndjson
`)
}
