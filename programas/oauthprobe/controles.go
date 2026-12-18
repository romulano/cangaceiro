package main

import (
	"context"
	"strings"
)

func (a *app) emitirControle(c string, ok bool, t tentativa, apos int, motivo string) {
	e := evt{"controle": c, "ok": ok, "estagio": t.EstagioMax, "status": t.Status, "apos": apos}
	if motivo != "" {
		e["motivo"] = motivo
	}
	if t.ErrCode != "" {
		e["err_code"] = t.ErrCode
	}
	emit("oauthctl", e)
}

func tamFinal(t tentativa) int {
	if len(t.Hops) == 0 {
		return 0
	}
	return t.Hops[len(t.Hops)-1].Len
}

func separaveis(c1, c2 tentativa) (bool, string) {
	if c1.EstagioMax != c2.EstagioMax {
		return true, "estágios diferentes (" + c1.EstagioMax + " × " + c2.EstagioMax + ")"
	}
	if c1.ErrCode != c2.ErrCode {
		return true, "error= diferente (" + ou(c1.ErrCode, "nenhum") + " × " + ou(c2.ErrCode, "nenhum") + ")"
	}
	if c1.Status != c2.Status {
		return true, "status diferente (" + itoa(c1.Status) + " × " + itoa(c2.Status) + ")"
	}
	t1, t2 := tamFinal(c1), tamFinal(c2)
	d := t1 - t2
	if d < 0 {
		d = -d
	}
	margem := t1 / 20
	if margem < 32 {
		margem = 32
	}
	if d > margem {
		return true, "corpo com " + itoa(d) + " bytes de diferença"
	}
	return false, "mesmo estágio, mesmo status e " + itoa(d) + " bytes de diferença"
}

func erroDeRede(t tentativa) string {
	if len(t.Hops) == 0 {
		return "nenhuma requisição chegou a ser feita"
	}
	u := t.Hops[len(t.Hops)-1]
	if u.Status == 0 && u.Erro != "" {
		return u.Erro
	}
	return ""
}

func (a *app) controlesIniciais(ctx context.Context) bool {
	diga("")
	diga("controles")
	c1 := a.tentar(ctx, a.cli, "C1", "controle", "redirect_uri legítimo", a.legit, nil, nil)
	a.c1 = c1
	if e := erroDeRede(c1); e != "" {
		a.fatal = "o controle C1 não obteve resposta nenhuma do alvo: " + e
		a.pararMotivo = a.fatal
		a.emitirControle("C1", false, c1, 0, "sem resposta do alvo")
		return false
	}
	okC1 := c1.EstagioMax == estEmissao
	a.emitirControle("C1", okC1, c1, 0, map[bool]string{true: "", false: "não chegou à emissão"}[okC1])
	diga("  C1 ACEITE      : %-9s %-3d %-28s %s", c1.EstagioMax, c1.Status,
		descreveEmissao(c1), map[bool]string{true: "OK", false: "FALHOU"}[okC1])

	c2 := a.tentar(ctx, a.cli, "C2", "controle", "https://evil.invalid/cb", c2Redirect, nil, nil)
	a.c2 = c2
	okC2 := c2.EstagioMax != estEmissao
	a.emitirControle("C2", okC2, c2, 0, map[bool]string{true: "", false: "destino obviamente estranho foi aceito"}[okC2])
	diga("  C2 REJEIÇÃO    : %-9s %-3d %-28s %s", c2.EstagioMax, c2.Status,
		ou(c2.ErrCode, descreveEmissao(c2)), map[bool]string{true: "OK", false: "FALHOU"}[okC2])

	if c2.EstagioMax == estEmissao && !c2.Externo {
		temPAR := temParam(a.rawQuery, "request_uri") || temParam(a.rawQuery, "request")
		a.emitirControle("C4", false, c2, 0, "redirect_uri decorativo: C2 chegou à emissão no callback legítimo")
		diga("")
		if temPAR {
			diga("PARÂMETRO DECORATIVO (medido): com `redirect_uri=%s` E o `request_uri`/`request`", c2Redirect)
			diga("         intactos, o fluxo chegou a `emissao` no callback LEGÍTIMO (%s).", cortar(c2.Location, 70))
			diga("         O AS não lê o redirect_uri da query string — os parâmetros reais vivem no")
			diga("         objeto assinado (RFC 9101) ou no lado do servidor (RFC 9126). Mutá-lo testa")
			diga("         NADA. O alvo desta classe passa a ser o /par, fora do escopo desta ferramenta.")
			a.pararMotivo = "redirect_uri decorativo: PAR/JAR em uso"
		} else {
			diga("PARANDO: `redirect_uri=%s` foi IGNORADO — o fluxo chegou a `emissao` no", c2Redirect)
			diga("         callback legítimo (%s). Este AS usa o URI registrado", cortar(c2.Location, 60))
			diga("         e descarta o da query. Mutá-lo não prova nada; a matriz não vai rodar.")
			diga("         (Isto NÃO é uma falha: é validação por ignorar o parâmetro.)")
			a.pararMotivo = "redirect_uri ignorado: o AS usa sempre o URI registrado"
		}
		a.relatar("oauth-oraculo-cego", "info", "o redirect_uri da query não é lido por este AS",
			"controle C4: com `redirect_uri="+c2Redirect+"` o fluxo mesmo assim chegou a `emissao` em `"+
				cortar(c2.Location, 160)+"`. A matriz de mutação não foi executada porque o campo mutado "+
				"não participa da decisão. NADA foi testado sobre validação de destino.", a.o.url, "redirect_uri")
		return false
	}
	if c2.EstagioMax == estEmissao && c2.Externo {
		diga("")
		diga("O AS ACEITA QUALQUER DESTINO: `%s` foi aceito e emitiu `%s`.", c2Redirect, c2.Segredo)
		diga("         Não há allowlist para furar — o controle negativo virou o achado. A matriz")
		diga("         de mutação não acrescenta nada e não vai rodar.")
		a.pararMotivo = "o AS aceita qualquer redirect_uri (C2 aceito)"
		a.confirmar(ctx, &c2)
		a.relatarAceita(c2, "controle negativo C2")
		a.emitirTentativa(c2)
		return false
	}

	if !okC1 {
		diga("")
		diga("PARANDO: o controle C1 falhou — o `redirect_uri` LEGÍTIMO não chegou à emissão")
		diga("         (parou em `%s`, HTTP %d%s).", c1.EstagioMax, c1.Status, comErro(c1))
		switch c1.EstagioMax {
		case estLogin:
			diga("         A sessão do AS não está viva neste cliente HTTP. Colha os cookies com")
			diga("         `navcap` (ou o navegador MCP) e passe em -c @cookies-sso.txt.")
		case estConsent:
			diga("         O fluxo parou na tela de CONSENTIMENTO (primeiro grant deste client_id).")
			diga("         Complete o consentimento UMA vez à mão no navegador e repita.")
		default:
			diga("         Sem um \"sim\" reconhecível não existe \"aceito\" a medir neste alvo.")
		}
		diga("         NADA foi testado. Isto não é um resultado negativo.")
		a.pararMotivo = "controle C1 não chegou à emissão (" + c1.EstagioMax + ")"
		a.relatar("oauth-oraculo-cego", "info", "controle positivo C1 falhou: o teste não aconteceu",
			"o `redirect_uri` legítimo parou em `"+c1.EstagioMax+"` (HTTP "+itoa(c1.Status)+"). Sem um "+
				"aceite reconhecível, toda variante \"rejeitada\" significa apenas \"não perguntada\".",
			a.o.url, a.legit)
		return false
	}
	if !okC2 {
		a.pararMotivo = "controle C2 não recusou evil.invalid"
	}

	sep, porque := separaveis(c1, c2)
	a.emitirControle("C3", sep, c2, 0, map[bool]string{true: "", false: porque}[sep])
	diga("  C3 SEPARÁVEL   : %s", porque)
	if !sep {
		diga("")
		diga("PARANDO: o redirect_uri legítimo e `%s` produzem a MESMA resposta", c2Redirect)
		diga("         (%s). Este endpoint não separa destino aceito de destino", porque)
		diga("         recusado, então nenhuma mutação provaria nada aqui. NADA foi testado.")
		a.pararMotivo = "C3: aceito e recusado são indistinguíveis"
		a.relatar("oauth-oraculo-cego", "info", "o oráculo não separa aceito de recusado",
			"C1 (legítimo) e C2 (`"+c2Redirect+"`) responderam igual: "+porque+". A matriz não rodou.",
			a.o.url, a.legit)
		return false
	}
	a.emitirTentativa(c1)
	a.emitirTentativa(c2)
	return true
}

func descreveEmissao(t tentativa) string {
	if t.EstagioMax != estEmissao {
		return ou(t.ErrCode, "—")
	}
	return t.Segredo + "= → " + ou(t.Dest.Whatwg, "?")
}

func comErro(t tentativa) string {
	if t.ErrCode == "" {
		return ""
	}
	return ", error=" + t.ErrCode
}

func (a *app) recheck(ctx context.Context, apos int) bool {
	c1 := a.tentar(ctx, a.cli, "C1@"+itoa(apos), "controle", "recheck do controle positivo", a.legit, nil, nil)
	ok := c1.EstagioMax == estEmissao
	a.emitirControle("C1", ok, c1, apos, map[bool]string{true: "", false: "era `" + a.c1.EstagioMax + "`, virou `" + c1.EstagioMax + "`"}[ok])
	if ok {
		return true
	}
	diga("")
	diga("PARANDO na tentativa %d: o controle C1 deixou de ser aceito (era `%s`, virou `%s`).",
		apos, a.c1.EstagioMax, c1.EstagioMax)
	diga("         A sessão do AS morreu. As %d primeiras tentativas valem; daí em diante o", apos)
	diga("         resultado é VAZIO, não é negativo. Recolha os cookies de novo e repita com")
	diga("         -so ou -matriz nas famílias que faltaram.")
	a.pararMotivo = "C1 caiu na tentativa " + itoa(apos) + " (sessão do AS morreu)"
	return false
}

func (a *app) matriz(ctx context.Context) {
	var muts []mutacao
	if a.o.so != "" {
		muts = []mutacao{{Familia: "so", Idx: 1, Valor: a.o.so, Nota: "valor literal passado em -so"}}
	} else {
		muts = gerarMatriz(a.legit, a.evil, nonceHex(), a.o.chain, a.familias)
	}
	if len(muts) == 0 {
		diga("")
		diga("nenhuma mutação para rodar (verifique -matriz).")
		return
	}
	diga("")
	diga("matriz de redirect_uri — %d variantes, destino do operador `%s`", len(muts), a.evil)
	feitas := map[string]bool{}
	rodadas := 0
	for i, m := range muts {
		if ctx.Err() != nil {
			a.pararMotivo = "interrompido por sinal"
			break
		}
		if i > 0 && i%a.o.recheck == 0 {
			if !a.recheck(ctx, i) {
				a.invalidadas = len(muts) - i
				break
			}
		}
		if feitas[m.Familia] && !a.o.tudo {
			a.naoRodaram = append(a.naoRodaram, m.Slug())
			continue
		}
		t := a.tentar(ctx, a.cli, m.Slug(), m.Familia, m.Nota, m.Valor, nil, nil)
		rodadas++
		switch t.Veredito {
		case vAceito:
			a.confirmar(ctx, &t)
			a.aceitas = append(a.aceitas, t)
			a.relatarAceita(t, m.Nota)
			feitas[m.Familia] = true
		case vInterno:
			diga("  %-13s %-46s ACEITO, destino interno (%s)", m.Slug(), cortar(m.Valor, 46), t.Dest.Whatwg)
			a.relatar("oauth-uri-nao-exato", "low", "o AS aceita variante do URI registrado",
				"`"+m.Valor+"` foi aceito e emitiu `"+t.Segredo+"` para `"+cortar(t.Location, 120)+
					"`. O destino continua no host legítimo, então isto sozinho NÃO é tomada de conta — "+
					"é a prova de que a comparação não é por igualdade (RFC 6749 §3.1.2.3 manda comparação "+
					"simples de string). Vira ATO no dia em que existir um open redirect nesse caminho: "+
					"passe o caminho em -chain.", t.URL, m.Valor)
			feitas[m.Familia] = true
		case vLegitimo:
			diga("  %-13s %-46s = o URI registrado (nada mutado)", m.Slug(), cortar(m.Valor, 46))
		case vIgnorado:
			diga("  %-13s %-46s ignorado (emitiu para o URI registrado)", m.Slug(), cortar(m.Valor, 46))
		case vRejeitado:
			diga("  %-13s %-46s rejeitado (%s)", m.Slug(), cortar(m.Valor, 46), ou(t.ErrCode, "sem error="))
		case vNaoChegou:
			diga("  %-13s %-46s NÃO CHEGOU à validação (%s)", m.Slug(), cortar(m.Valor, 46), t.EstagioMax)
		default:
			if t.Dest.Whatwg != "" && !a.proprios[t.Dest.Whatwg] && t.Location != "" {
				a.relatar("oauth-redirect-indicio", "med", "o AS desviou para fora, sem segredo junto",
					"`"+m.Valor+"` produziu `"+cortar(t.Location, 160)+"` — destino `"+t.Dest.Whatwg+
						"`, fora do alvo, mas SEM `code`/`access_token` na URL e sem troca aceita no /token. "+
						"É indício, não vazamento: falta a perna que prova que credencial chegou lá.",
					t.URL, m.Valor)
			} else {
				diga("  %-13s %-46s ambíguo (%s, HTTP %d)", m.Slug(), cortar(m.Valor, 46), t.EstagioMax, t.Status)
			}
		}
		a.emitirTentativa(t)
	}
	if rodadas > 0 && len(a.aceitas) == 0 {
		diga("")
		diga("nenhuma das %d variantes executadas foi aceita para um destino fora do alvo.", rodadas)
	}
}

func (a *app) relatarAceita(t tentativa, nota string) {
	perna1 := "o `Location` do AS foi `" + cortar(t.Location, 200) + "`: destino `" +
		ou(t.Dest.Whatwg, t.Dest.Go) + "`, fora do alvo, carregando `" + t.Segredo + "` no " + t.Onde + "."
	if t.StateEcoado {
		perna1 += " O `state` traz o nonce `" + t.Nonce + "`, sorteado por esta execução segundos antes: " +
			"nenhum cache, página de erro ou resposta pronta poderia tê-lo escrito ali."
	} else {
		perna1 += " ATENÇÃO: o `state` de volta NÃO contém o nonce desta execução — confirme à mão que a " +
			"resposta é desta tentativa e não de uma anterior."
	}
	if nota != "" {
		perna1 = "variante: " + nota + ". " + perna1
	}

	if t.Segredo == "access_token" || t.Segredo == "id_token" {
		det := perna1 + " Não existe troca no /token para recusar depois: o segredo do fluxo implícito " +
			"cai no FRAGMENTO e já é utilizável."
		if t.Sub != "" {
			det += " Lido com esse token, o /userinfo devolveu " + t.Sub + " — é sessão real."
		}
		a.relatar("oauth-token-fragmento", ajustar("crit", t), "`"+t.Segredo+"` entregue a destino mutado",
			det, t.URL, t.RedirectURI)
		return
	}

	switch {
	case t.Trocado && t.Sub != "":
		a.relatar("oauth-code-vazado", ajustar("crit", t),
			"tomada de conta por redirect_uri: as três pernas fecham",
			perna1+" A troca foi ACEITA: `POST "+a.tokenURL+"` com `redirect_uri="+t.RedirectURI+
				"` byte a byte devolveu HTTP "+itoa(t.TokenStatus)+" com `access_token`. O RFC 6749 §4.1.3 "+
				"obriga o AS a comparar esse valor com o da autorização — a troca aceita é o próprio AS "+
				"declarando que aceitou o destino do atacante. E o `/userinfo` com esse token devolveu "+
				t.Sub+": é a sessão dessa conta, alcançável por quem controlar `"+
				ou(t.Dest.Whatwg, t.Dest.Go)+"`.", t.URL, t.RedirectURI)
	case t.Trocado:
		a.relatar("oauth-code-vazado", ajustar("crit", t),
			"o AS emitiu e TROCOU credencial para um destino fora do alvo",
			perna1+" A troca foi ACEITA (HTTP "+itoa(t.TokenStatus)+", `access_token` obtido) com o "+
				"`redirect_uri` mutado byte a byte. Falta só a terceira perna: rode com -userinfo para "+
				"nomear a conta — sem isso o relatório não diz de QUEM é o token, e o triador tem razão "+
				"em não acreditar.", t.URL, t.RedirectURI)
	case a.o.troca:
		a.relatar("oauth-redirect-aceito", ajustar("high", t),
			"o AS emitiu `code` para fora do alvo, mas a troca foi recusada",
			perna1+" A segunda perna NÃO fechou: `POST "+a.tokenURL+"` com o mesmo `redirect_uri` "+
				"devolveu HTTP "+itoa(t.TokenStatus)+" ("+ou(t.TokenErr, "sem error=")+"). O `code` chega "+
				"ao host do atacante mas não é resgatável do jeito testado — pode ser cliente confidencial "+
				"(tente -client-secret), PKCE obrigatório, ou o /token conferindo o URI de outra forma. "+
				"NÃO é tomada de conta demonstrada: é vazamento de code.", t.URL, t.RedirectURI)
	default:
		a.relatar("oauth-redirect-aceito", ajustar("high", t),
			"o AS emitiu `code` para um destino fora do alvo",
			perna1+" A segunda perna não foi tentada (sem -troca). Repita com `-troca -userinfo` para "+
				"fechar a prova: é a troca aceita no /token que separa \"apontou para fora\" de "+
				"\"emitiu credencial para lá\".", t.URL, t.RedirectURI)
	}
}

func ajustar(sev string, t tentativa) string {
	if t.Divergiu || t.Ambiguo {
		return rebaixar(sev)
	}
	return sev
}

func (a *app) encerrar() {
	emit("estagios", evt{
		"total": a.total, "login": a.hist[estLogin], "consent": a.hist[estConsent],
		"validacao": a.hist[estValida], "emissao": a.hist[estEmissao],
		"desconhecido": a.hist[estDesc],
	})
	diga("")
	diga("estágios : %d tentativas — login=%d consent=%d validacao=%d emissao=%d desconhecido=%d",
		a.total, a.hist[estLogin], a.hist[estConsent], a.hist[estValida],
		a.hist[estEmissao], a.hist[estDesc])

	if a.hist[estEmissao] == 0 && a.total > 0 {
		diga("")
		diga("TESTE NÃO ACONTECEU: nenhuma das %d tentativas chegou ao estágio de emissão.", a.total)
		diga("         %d pararam em `login`, %d em `consent`, %d em `validacao`.",
			a.hist[estLogin], a.hist[estConsent], a.hist[estValida])
		diga("         O redirect_uri não foi validado por ninguém: a sessão do AS não está viva")
		diga("         neste cliente HTTP, e \"rejeitado\" aqui significa \"não perguntado\".")
		diga("         Colha os cookies do AS com `navcap` (ou o navegador MCP) e passe em")
		diga("         -c @cookies-sso.txt; se o histograma ficar em `consent`, complete o")
		diga("         consentimento UMA vez à mão e repita.")
		emit("finding", evt{"ftype": "oauth-oraculo-cego", "sev": "info",
			"title": "nenhuma tentativa chegou à emissão: o teste não aconteceu",
			"detail": "histograma de estágios: login=" + itoa(a.hist[estLogin]) + " consent=" +
				itoa(a.hist[estConsent]) + " validacao=" + itoa(a.hist[estValida]) + " emissao=0. " +
				"Nenhum resultado desta execução vale como negativo.",
			"url": a.o.url, "alvo": a.legit, "cmds": []string{a.comandoCompleto()}})
	}

	diga("")
	if a.achados == 0 {
		diga("nada confirmado. Isto NÃO é \"o SSO é seguro\":")
	} else {
		diga("%d achado(s). O que NÃO foi testado nesta execução:", a.achados)
	}
	for _, l := range a.pendencias() {
		diga("  · %s", l)
	}
	if a.pararMotivo != "" {
		diga("")
		diga("parada  : %s", a.pararMotivo)
	}
}

func (a *app) pendencias() []string {
	var p []string
	if a.pararMotivo != "" {
		p = append(p, "a execução PAROU antes do fim: "+a.pararMotivo)
	}
	if a.invalidadas > 0 {
		p = append(p, itoa(a.invalidadas)+" variantes ficaram sem rodar depois da queda do controle")
	}
	if len(a.naoRodaram) > 0 && !a.o.tudo {
		p = append(p, itoa(len(a.naoRodaram))+" variantes puladas porque a família já tinha confirmado "+
			"(-parar-no-primeiro=false roda todas)")
	}
	faltando := []string{}
	for _, f := range familiasConhecidas {
		if !a.familias[f] {
			faltando = append(faltando, f)
		}
	}
	if len(faltando) > 0 {
		p = append(p, "famílias fora de -matriz: "+strings.Join(faltando, ", "))
	}
	if !a.o.troca {
		p = append(p, "a troca no /token não foi tentada (-troca): sem ela nada passa de `high`")
	}
	if !a.o.userinfo {
		p = append(p, "o /userinfo não foi lido (-userinfo): nenhum achado nomeia a conta")
	}
	if !a.o.pkce {
		p = append(p, "PKCE não testado (-pkce)")
	}
	if !a.o.estado {
		p = append(p, "state/nonce, reuso de code e code cross-client não testados (-state)")
	}
	if !a.o.resptype {
		p = append(p, "troca de response_type e fluxo implícito não testados (-resptype)")
	}
	if a.cli2 == nil {
		p = append(p, "state cross-sessão não testado (exige -c2 com uma SEGUNDA conta sua)")
	}
	p = append(p, "esta ferramenta não executa JavaScript, não faz SAML, não testa fixação de "+
		"sessão, CORS nem atributos de cookie")
	fr, _ := a.lim.resumo()
	if fr > 0 {
		p = append(p, itoa(fr)+" respostas vieram sob 429/503 — rate limit é ausência de TESTE, "+
			"não ausência de vulnerabilidade")
	}
	return p
}
