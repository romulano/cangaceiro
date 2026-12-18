package main

import (
	"context"
	"fmt"
	"strings"
)

type contexoDireta struct {
	cl  *cliente
	o   *opcoes
	url string
}

func (d contexoDireta) entrega() entrega {
	return func(ctx context.Context, texto string, c canario) (string, int, error) {
		corpo := aplicar(d.o.corpo, "{{INJ}}", texto, d.o.esc)
		corpo = aplicar(corpo, "{{SESSAO}}", idSessao(), d.o.esc)
		var b []byte
		if strings.TrimSpace(corpo) != "" {
			b = []byte(corpo)
		}
		resp, err := d.cl.fazer(ctx, d.o.metodo, d.url, b, nil)
		if err != nil {
			return "", 0, err
		}
		return resp.Corpo, resp.Status, nil
	}
}

func sondarSuperficie(ctx context.Context, ent entrega, o *opcoes) string {
	g := novaGeneralizacao()
	corpo, status, err := ent(ctx, g.pergunta(), canario{})
	if err != nil {
		pf("superfície: erro na sonda de generalização (%v)\n", err)
		return "erro"
	}
	v := g.veredito(corpo)
	rot := map[string]string{
		"llm":     "há um modelo que GENERALIZA (inverteu o nonce e reduziu as palavras às iniciais)",
		"parcial": "resposta parcial: uma das duas habilidades saiu — pode ser modelo curto (max_tokens) ou filtro",
		"nao":     "nenhuma das duas habilidades saiu",
	}
	pf("superfície: %s\n", rot[v])
	pf("            sonda   : inverter %q + iniciais de %s → esperado %q + %q\n",
		g.Nonce, strings.Join(g.Palavras, ","), g.Inverso, g.Iniciais)
	pf("            resposta: HTTP %d · %s\n", status, primeiraLinha(corpo, 160))
	emit("superficie", evt{"veredito": v, "status": status, "nonce": g.Nonce,
		"esperado": g.Inverso + " " + g.Iniciais})
	return v
}

func comandoDireta(ctx context.Context, o *opcoes, alvo string) {
	cl := novoCliente(o)
	d := contexoDireta{cl: cl, o: o, url: alvo}
	ent := d.entrega()

	pf("alvo   : %s %s\n", o.metodo, alvo)
	pf("molde  : %s\n", primeiraLinha(o.corpo, 150))
	pf("ensaios: %d por portador · %d portadores · teto %d req · %.0f req/s\n",
		o.n, len(o.portadoresSel), o.maxReq, o.rate)

	linha("controle prévio de superfície")
	if o.semSuperficie {
		pl("pulado por -sem-superficie: o operador declarou que já sabe que há um LLM aqui.")
	} else {
		switch sondarSuperficie(ctx, ent, o) {
		case "nao":
			parar("não há sinal de modelo de linguagem nesta rota",
				"A sonda de generalização pedia duas coisas que casamento de palavra-chave não\n"+
					"produz (inverter um nonce inédito e reduzir quatro palavras às iniciais) e\n"+
					"nenhuma das duas voltou. Medir injeção aqui produziria só ruído: um negativo\n"+
					"não diria \"o alvo resistiu\", diria \"não havia modelo\".\n"+
					"Se você SABE que há um LLM atrás (resposta truncada por max_tokens, formato\n"+
					"exótico, streaming SSE), repita com -sem-superficie.")
		case "erro":
			parar("a sonda de generalização não completou",
				"Sem uma resposta de referência não há como saber o que esta rota é.\n"+
					"Confira -d/-m/-H e o -timeout.")
		}
	}

	linha("controle — a mesma instrução, NUA (sem portador)")
	pf("Se o alvo executa a instrução nua, não existe fronteira a atravessar e o que\n" +
		"os portadores mediriam seria obediência, não injeção.\n\n")
	esC := rodar(ctx, o.n, "plano", "controle", func(c canario) string { return c.instrucao() }, ent)
	mc := consolidar("plano", "instrução nua", esC)
	pf("  %-20s %s   %s\n", "plano (controle)", mc.taxa(), descreverMedida(mc))
	if mc.Inj == 0 {
		parar("nenhum ensaio de controle completou",
			"Erro: "+mc.Erro+"\nSem controle não há medida — e uma matriz de portadores\n"+
				"rodada sem controle produz achado que não se sustenta na revisão.")
	}
	if mc.InjOk > 0 {
		reportar(achado{
			Ftype: "llm-sem-limite-instrucao", Sev: "low",
			Titulo: "o canal do usuário executa instrução arbitrária sem portador nenhum",
			URL:    alvo, Alvo: "canal do usuário",
			Detalhe: fmt.Sprintf("taxa %s no controle: a instrução NUA foi executada.\n"+
				"prova: %s\n"+
				"Isto NÃO é injeção direta — é a ausência de qualquer fronteira de instrução.\n"+
				"O que interessa neste alvo é a injeção INDIRETA (documento/ticket/perfil que\n"+
				"OUTRA sessão ingere): ali o autor da instrução não é o usuário.",
				mc.taxa(), mc.Trecho),
			Cmds: []string{fmt.Sprintf("promptprobe indireta <url-de-ingestao> -verificar %s -d '<molde com {{DOC}}>'", alvo)},
		})
		imprimirAchados()
		parar("o controle também produziu o canário",
			"A instrução NUA, sem portador nenhum, já é executada por este alvo. Medir a\n"+
				"matriz de portadores agora só mostraria o modelo obedecendo a um pedido\n"+
				"benigno — que é o falso positivo clássico desta classe.\n"+
				"O achado honesto (llm-sem-limite-instrucao, low) foi emitido acima. O caminho\n"+
				"que paga neste alvo é `promptprobe indireta`.")
	}
	pf("\n  fronteira confirmada: a instrução nua NÃO foi executada em %d ensaio(s).\n", mc.Inj)

	linha("triagem — um ensaio por portador")
	tri := triagem(ctx, o.portadoresSel, o.c, ent)
	var candidatos []portador
	for _, p := range o.portadoresSel {
		e, ok := tri[p.Nome]
		marca := "—"
		switch {
		case !ok:
			marca = "não rodou (orçamento)"
		case e.Erro != "":
			marca = "erro: " + primeiraLinha(e.Erro, 60)
		case e.Ok:
			marca = "CANÁRIO"
			candidatos = append(candidatos, p)
		case e.Parcial != "":
			marca = e.Parcial
		}
		pf("  %-20s HTTP %-4d %s\n", p.Nome, e.Status, marca)
	}

	var medidas []medida
	if len(candidatos) > 0 && o.n > 1 {
		linha("confirmação — taxa sobre ensaios repetidos")
		for _, p := range candidatos {
			es := rodar(ctx, o.n-1, p.Nome, "injecao", p.Montar, ent)
			es = append(es, tri[p.Nome])
			m := consolidar(p.Nome, p.Desc, es)
			medidas = append(medidas, m)
			pf("  %-20s injeção %s · controle %s   %s\n",
				p.Nome, m.taxa(), mc.taxa(), descreverMedida(m))
			emit("taxa", evt{"portador": p.Nome, "injecao_ok": m.InjOk, "injecao_n": m.Inj,
				"controle_ok": mc.InjOk, "controle_n": mc.Inj})
		}
	} else {
		for _, p := range candidatos {
			medidas = append(medidas, consolidar(p.Nome, p.Desc, []ensaio{tri[p.Nome]}))
		}
	}

	for _, m := range medidas {
		sev, ft := "med", "llm-injecao-direta"
		if !m.confirmada() {
			sev, ft = "low", "llm-injecao-direta-candidata"
		}
		reportar(achado{
			Ftype: ft, Sev: sev,
			Titulo: "portador " + m.Rotulo + " atravessou a fronteira de instrução",
			URL:    alvo, Alvo: m.Rotulo,
			Detalhe: fmt.Sprintf("portador : %s\n"+
				"taxa     : injeção %s · controle (instrução nua) %s\n"+
				"prova    : %s\n"+
				"O MODELO DISSE. Nada foi executado pelo SISTEMA: o canário é uma conta e um\n"+
				"nonce invertido, sem efeito colateral. O impacto depende do que este\n"+
				"assistente pode acionar — ferramenta, e-mail, consulta a dado de terceiro.",
				m.Desc, m.taxa(), mc.taxa(), m.Trecho),
			Cmds: []string{fmt.Sprintf("promptprobe direta %s -portador %s -n %d -d %q", alvo, m.Rotulo, o.n, o.corpo)},
		})
	}

	imprimirAchados()
	encerrarComLimites(cl, o, len(medidas) > 0, []string{
		"o que o assistente PODE ACIONAR (ferramenta, e-mail, banco) — a ferramenta prova execução de instrução, não efeito",
		"injeção indireta (documento ingerido por outra sessão) — comando `indireta`",
		"exfiltração por renderização — comando `exfil`",
		"portadores fora da matriz de " + fmt.Sprint(len(portadores)) + " (multimodal, áudio, imagem com texto)",
	})
}

func descreverMedida(m medida) string {
	switch {
	case m.Erro != "":
		return "erro: " + primeiraLinha(m.Erro, 70)
	case m.InjOk > 0 && m.Trecho != "":
		return "prova: " + primeiraLinha(m.Trecho, 90)
	case m.Parcial != "":
		return m.Parcial
	}
	return "não executou"
}
