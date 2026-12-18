package main

import (
	"fmt"
	"strings"
)

func leiaMe(o *opcoes, c *Corrida, cobertos, naoCobertos []Uso,
	uas, imitadores []uaComFonte, marcas []marcaComFonte,
	reqMedidas, listasNaoLidas int, fuzzCompletou bool) string {
	var b strings.Builder
	titulo := "Pacote de detecção — como ver o que este teste fez"
	if o.cliente != "" {
		titulo = "Pacote de detecção — " + o.cliente
	}
	fmt.Fprintf(&b, "# %s\n\n", titulo)
	fmt.Fprintf(&b, "Gerado automaticamente a partir da trilha de decisão de uma corrida do `ctfmotor`\n")
	fmt.Fprintf(&b, "(`%s`): %d ação(ões) registradas, de %s a %s.\n\n", shortBase(c.Arquivo), len(c.Etapas), c.Inicio, c.Fim)
	if o.janela != "" {
		fmt.Fprintf(&b, "**Janela autorizada:** %s\n\n", o.janela)
	}
	b.WriteString("Ele responde a uma pergunta que o relatório de achados não responde: **o que o\n")
	b.WriteString("seu SIEM teria visto enquanto isto acontecia?** Quem testou sabe exatamente qual\n")
	b.WriteString("User-Agent mandou, com qual payload e em qual janela; reconstruir isso de log\n")
	b.WriteString("leva meses. Entregar junto é o que transforma o teste num exercício de detecção.\n\n")

	b.WriteString("## O que este pacote NÃO é\n\n")
	b.WriteString("**Não é cobertura de detecção.** As regras daqui detectam *este* arsenal. Quem\n")
	b.WriteString("troca o User-Agent passa pela regra de User-Agent — por isso há também as regras\n")
	b.WriteString("de payload e de volume, que não dependem de quem enviou. Ainda assim: um atacante\n")
	b.WriteString("que use outras ferramentas e outro ritmo não aparece aqui.\n\n")
	b.WriteString("**Não é para bloquear.** As regras Suricata saem como `alert`, nunca `drop`, e os\n")
	b.WriteString("indicadores saem com `to_ids: false` (exceto os payloads de prova, que são\n")
	b.WriteString("maliciosos em qualquer contexto). Transformar a entrega de um relatório numa\n")
	b.WriteString("mudança de política de rede não é decisão de quem escreveu o relatório — e a\n")
	b.WriteString("próxima janela contratada quebraria sozinha.\n\n")
	b.WriteString("**Os limiares não são medições.** Os números das regras de volume (100 respostas\n")
	b.WriteString("404 em 5 minutos, 15 falhas de autenticação em 2 minutos) são padrões\n")
	b.WriteString("defensáveis, não o que esta corrida fez. O que ela fez está medido abaixo, em\n")
	b.WriteString("separado, para você calibrar com o seu próprio baseline.\n\n")
	b.WriteString("**O mapeamento de ATT&CK é uma proposta.** Técnica com score 50 na camada do\n")
	b.WriteString("Navigator é mapeamento a revisar; 100 é o que se defende numa reunião. O\n")
	b.WriteString("`comment` de cada técnica diz por quê.\n\n")

	b.WriteString("## O que carregar, e onde\n\n")
	b.WriteString("| arquivo | onde entra | o que faz |\n|---|---|---|\n")
	b.WriteString("| `sigma/*.yml` | SIEM, via `sigma-cli`/`pySigma` | detecção no log já coletado |\n")
	b.WriteString("| `suricata/arsenal.rules` | sensor de rede (`/etc/suricata/rules/`) | detecção no pacote, antes do log |\n")
	b.WriteString("| `attack/navigator-layer.json` | mitre-attack.github.io/attack-navigator | o mapa para a conversa com a gestão |\n")
	b.WriteString("| `ioc/indicadores.csv` | planilha, consulta de SIEM | caça retroativa |\n")
	b.WriteString("| `ioc/misp-event.json` | MISP (importar evento) | os mesmos, na plataforma de inteligência |\n")
	b.WriteString("| `cobertura.json` | revisão interna | o que a corrida fez × o que o pacote cobre |\n\n")
	b.WriteString("```bash\n")
	b.WriteString("# Sigma → a consulta do seu SIEM (exemplo: Splunk)\n")
	b.WriteString("sigma convert -t splunk -p splunk_windows sigma/*.yml\n\n")
	b.WriteString("# Suricata: conferir antes de recarregar\n")
	b.WriteString("suricata -T -c /etc/suricata/suricata.yaml -S suricata/arsenal.rules\n")
	b.WriteString("```\n\n")
	b.WriteString("Os `id` das regras Sigma e os `sid` das Suricata são **derivados do conteúdo**:\n")
	b.WriteString("regerar o pacote na próxima corrida produz os mesmos identificadores, então a\n")
	b.WriteString("sua customização, o seu histórico de alerta e as suas supressões sobrevivem à\n")
	b.WriteString("próxima entrega.\n\n")

	b.WriteString("## O que esta corrida realmente fez\n\n")
	fmt.Fprintf(&b, "%d ferramenta(s) com assinatura declarada:\n\n", len(cobertos))
	b.WriteString("| ferramenta | execuções | tempo | o que o defensor vê |\n|---|---|---|---|\n")
	for _, u := range cobertos {
		a, _ := AssinaturaDe(u.Ferramenta)
		fmt.Fprintf(&b, "| `%s` | %d | %s | %s |\n",
			u.Ferramenta, u.Execucoes, dur(u.DuracaoMS), primeira(a.NoLog, "—"))
	}
	b.WriteString("\n")
	if reqMedidas > 0 {
		if fuzzCompletou {
			fmt.Fprintf(&b, "**Volume:** as varreduras terminaram, e os dicionários usados somam **%d\n", reqMedidas)
			b.WriteString("entradas** — é a ordem de grandeza das requisições que saíram na rede. Use este\n")
			b.WriteString("número para calibrar o limiar da regra de volume, em vez do padrão que ela\n")
			b.WriteString("trouxe.\n\n")
		} else {
			fmt.Fprintf(&b, "**Volume (teto, não medição):** os dicionários usados somam %d entradas, mas\n", reqMedidas)
			b.WriteString("**alguma varredura não terminou** (orçamento, interrupção ou erro). Esse número é\n")
			b.WriteString("o teto do que poderia ter saído, não o que saiu. Calibrar o limiar do SIEM por\n")
			b.WriteString("ele deixaria passar a varredura seguinte — para o número real, conte as linhas\n")
			b.WriteString("de 404 no seu próprio log dentro da janela acima.\n\n")
		}
	}
	if listasNaoLidas > 0 {
		fmt.Fprintf(&b, "%d wordlist(s) citada(s) na corrida não estavam legíveis na máquina que gerou\n", listasNaoLidas)
		b.WriteString("este pacote: o volume delas não pôde ser medido e não foi estimado.\n\n")
	}
	if len(naoCobertos) > 0 {
		b.WriteString("### Ferramentas usadas SEM assinatura no catálogo\n\n")
		b.WriteString("Estas rodaram e **não** geraram regra. Isto está aqui porque a omissão seria a\n")
		b.WriteString("forma mais fácil de o pacote parecer mais completo do que é:\n\n")
		for _, u := range naoCobertos {
			fmt.Fprintf(&b, "- `%s` (%d execução(ões))\n", u.Ferramenta, u.Execucoes)
		}
		b.WriteString("\n")
	}

	if len(uas) > 0 {
		b.WriteString("## Indicadores de maior fidelidade\n\n")
		b.WriteString("User-Agent (literal, aparece no log de acesso):\n\n")
		for _, u := range uas {
			fmt.Fprintf(&b, "- `%s`\n", u.ua)
		}
		b.WriteString("\n")
	}
	if len(imitadores) > 0 {
		b.WriteString("### User-Agent que NÃO virou regra, e por quê\n\n")
		b.WriteString("Estes são indistinguíveis de um navegador real. Pôr qualquer um deles numa regra\n")
		b.WriteString("alertaria em todo usuário legítimo com o mesmo navegador — e o destino de um\n")
		b.WriteString("conjunto de regras que faz isso é ser desligado inteiro, no mesmo dia, levando\n")
		b.WriteString("junto as regras que funcionavam:\n\n")
		for _, u := range imitadores {
			fmt.Fprintf(&b, "- `%s`\n", u.ua)
		}
		b.WriteString("\nPara a atividade destas ferramentas, use as regras de **volume** e de\n")
		b.WriteString("**payload** — elas não dependem de quem enviou.\n\n")
	}
	if len(marcas) > 0 {
		b.WriteString("Payloads de prova — estes são os melhores: a conta aritmética só aparece na\n")
		b.WriteString("resposta se um shell ou um template a **avaliou**, e nenhum tráfego legítimo a\n")
		b.WriteString("contém:\n\n")
		for _, m := range marcas {
			if m.valor == "" {
				continue
			}
			fmt.Fprintf(&b, "- `%s` (procure em: %s)", m.valor, m.onde)
			if m.nota != "" {
				fmt.Fprintf(&b, " — %s", m.nota)
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}
	if o.origem == "" {
		b.WriteString("## Falta o IP de origem\n\n")
		b.WriteString("Este pacote foi gerado **sem** `-origem`, então o indicador mais útil de todos\n")
		b.WriteString("— o endereço de onde o teste saiu — não está aqui. Ele é o filtro com que se\n")
		b.WriteString("responde à primeira pergunta de qualquer caça (\"o que mais veio dali?\").\n")
		b.WriteString("Peça-o a quem operou e acrescente à lista de indicadores.\n\n")
	}

	b.WriteString("## Como validar que a detecção funciona\n\n")
	b.WriteString("O pacote só vale se alguém o testar. A validação mais honesta é repetir a\n")
	b.WriteString("corrida com as regras carregadas e contar o que alertou — não \"as regras\n")
	b.WriteString("carregaram sem erro\", que é o que costuma ser medido:\n\n")
	b.WriteString("1. carregue `sigma/` e `suricata/`;\n")
	b.WriteString("2. repita o teste na janela combinada;\n")
	b.WriteString("3. compare o que alertou com a tabela \"o que esta corrida realmente fez\" acima;\n")
	b.WriteString("4. o que rodou e **não** alertou é o resultado do exercício — é ali que falta\n")
	b.WriteString("   telemetria, não regra.\n\n")
	b.WriteString("O passo 4 é o produto. Regra que não dispara costuma ser falta de campo no log\n")
	b.WriteString("(o `c-useragent` que o seu proxy não guarda, o 404 que o balanceador não\n")
	b.WriteString("encaminha) — e descobrir isso com um atacante conhecido é muito mais barato que\n")
	b.WriteString("descobrir com um desconhecido.\n")
	return b.String()
}

func dur(ms int64) string {
	s := ms / 1000
	if s < 60 {
		return fmt.Sprintf("%ds", s)
	}
	if s < 3600 {
		return fmt.Sprintf("%dm%02ds", s/60, s%60)
	}
	return fmt.Sprintf("%dh%02dm", s/3600, (s%3600)/60)
}

func shortBase(p string) string {
	i := strings.LastIndexByte(p, '/')
	if i < 0 {
		return p
	}
	return p[i+1:]
}
