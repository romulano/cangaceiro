package main

import (
	"bytes"
	"context"
	"fmt"
	"sort"
	"strings"

	"aclbypass/rawreq"
)

type relatorio struct {
	o        opcoes
	alvo     Alvo
	ctl      controles
	nonceCam string

	itens              []*item
	porNome            map[string]*item
	extras             []evt
	familiasNaoRodadas []string
	naoTestado         []string
	sondasNaoRodadas   []string
	combos             int
}

func (r *relatorio) reg(it *item) {
	if r.porNome == nil {
		r.porNome = map[string]*item{}
	}
	r.porNome[it.nome] = it
}

func ftypePorFamilia(fam string) (string, string) {
	switch fam {
	case famVerbo:
		return "acl-metodo-nao-checado", "high"
	case famIP, famUser:
		return "acl-header-confianca", "high"
	case famPath:
		return "acl-header-path-honrado", "high"
	default:
		return "acl-bypass-discriminante", "high"
	}
}

func (r *relatorio) triar(it *item) {
	r.reg(it)
	if it.erro != "" {
		it.veredito = vErro
		return
	}
	m, base := it.m, r.ctl.base

	if it.nome == "verbo:TRACE" {
		if m.status >= 200 && m.status < 300 && strings.Contains(strings.ToLower(m.ctype), "message/http") &&
			bytes.Contains(m.corpo, []byte(r.inj().Nonce)) {
			it.marcar(vProva, "xst-trace", "med", "TRACE habilitado: XST",
				fmt.Sprintf("`%s` devolveu %s com Content-Type %q e o corpo contém o nonce %s, "+
					"que eu sorteei nesta execução e mandei em X-Aclbypass. O alvo não teria como "+
					"produzir esses 16 hexadecimais sozinho: ele está ecoando os meus cabeçalhos.",
					m.linha, m, m.ctype, r.inj().Nonce))
			return
		}
	}

	if it.envenenada {
		it.veredito = vDescartada
		return
	}

	if normalizadaNaBorda(m, r.alvo.Caminho) {
		it.veredito = vNormalizada
		return
	}
	if m.status == 429 || m.status == 503 {
		it.veredito = vErro
		it.erro = fmt.Sprintf("freada pelo alvo (%d) — não é recusa, é ausência de teste", m.status)
		return
	}
	if m.status == 401 || m.status == 403 {
		it.veredito = vBloqueada
		return
	}

	if m.status >= 200 && m.status < 300 {
		r.triar2xx(it)
		return
	}

	if m.status != base.status && !m.mesmoCorpo(base) {
		it.veredito = vMovimento
		return
	}
	it.veredito = vBloqueada
}

func (r *relatorio) triar2xx(it *item) {
	m := it.m
	ctl := r.ctl

	if m.semCorpo {
		if ctl.temAuth && m.clen >= 0 && m.clen == ctl.auth.tam &&
			m.clen != ctl.base.tam && (!ctl.temNonce || m.clen != ctl.nonce.tam) {
			ftype, _ := ftypePorFamilia(it.familia)
			it.marcar(vProva, ftype, "med", "a ACL não cobre este verbo (medido por Content-Length)",
				fmt.Sprintf("`%s` devolveu %d anunciando Content-Length %d — exatamente o tamanho do corpo "+
					"que o controle autenticado recebe (%d bytes), e diferente da negativa (%d) e do "+
					"caminho de nonce. Sem corpo não há prova de conteúdo, por isso `med` e não `high`: "+
					"repita com GET usando a mesma mutação de caminho para ler o recurso.",
					m.linha, m.status, m.clen, ctl.auth.tam, ctl.base.tam))
			return
		}
		it.veredito = vMovimento
		return
	}

	if ctl.temAuth && m.sha == ctl.auth.sha {
		it.marcar(vProva, "acl-bypass-corpo", "crit",
			"bypass de ACL provado: corpo byte a byte igual ao do controle autenticado",
			fmt.Sprintf("a request-line `%s`, SEM credencial nenhuma, devolveu %d com sha256 do corpo "+
				"idêntico ao do controle autenticado (%s). A requisição intocada devolve %s. "+
				"O controle de acesso está só na borda: qualquer byte a mais no caminho o contorna.",
				m.linha, m.status, corta(ctl.auth.sha, 16), ctl.base))
		return
	}

	if ctl.temDisc && bytes.Contains(m.corpo, []byte(ctl.disc)) {
		ftype, sev := ftypePorFamilia(it.familia)
		de := "extraído do corpo autenticado"
		if ctl.discDe == "marca" {
			de = "fornecido em -marca"
		}
		linha := "a request-line `" + m.linha + "`"
		if h := cabecInjetado(it.pedido); h != "" {
			linha += " com `" + h + "`"
		}
		it.marcar(vProva, ftype, sev, "bypass de ACL provado pelo discriminante",
			fmt.Sprintf("%s, SEM credencial nenhuma, devolveu %s e o corpo contém %q "+
				"(%s). Esse token está ausente da negativa (%s), do caminho de nonce e da raiz do "+
				"site — as três medições em que o alvo já mostrou o que entrega a quem não está "+
				"autorizado.", linha, m, corta(ctl.disc, 40), de, ctl.base))
		return
	}

	if ctl.casaNegativo(m) {
		it.veredito = vDescartada
		return
	}

	if !ctl.temDisc {
		it.marcar(vMovimento, "acl-bypass-candidata", "med",
			"2xx que difere dos três controles negativos, sem controle positivo",
			fmt.Sprintf("a request-line `%s` devolveu %s, diferente da negativa (%s), do caminho de "+
				"nonce e da raiz. Sem -cred nem -marca não há corpo autoritativo com que comparar: "+
				"isto mostra que a mutação MUDOU a resposta, não que o recurso protegido voltou. "+
				"Rode de novo com -cred para promover ou derrubar esta linha.", m.linha, m, ctl.base))
		return
	}
	it.veredito = vMovimento
}

func (r *relatorio) inj() Injecao { return montarInjecaoCache }

var montarInjecaoCache Injecao

func (r *relatorio) sondaReversa(ctx context.Context, s *sessao, cat []Mut, nonce8 string) {
	cabecs := []string{"X-Original-URL", "X-Rewrite-URL", "X-Override-URL"}
	presentes := map[string]bool{}
	for _, m := range cat {
		for _, c := range cabecs {
			if strings.Contains(m.Nome, c) {
				presentes[c] = true
			}
		}
	}
	if len(presentes) == 0 {
		return
	}
	if !r.ctl.temRaiz || r.ctl.raiz.status < 200 || r.ctl.raiz.status >= 300 {
		r.sondasNaoRodadas = append(r.sondasNaoRodadas,
			fmt.Sprintf("sonda reversa de X-Original-URL (a raiz do site responde %d, não 2xx: sem um "+
				"\"sim\" de referência a sonda não distingue nada)", r.ctl.raiz.status))
		return
	}
	fantasma := "/" + nonce8 + "-nao-existe"
	for _, c := range cabecs {
		if !presentes[c] || ctx.Err() != nil {
			continue
		}
		p := Base(r.alvo)
		p.AlvoCru = "/"
		p.Add(c, fantasma)
		m, erro := s.enviar(ctx, p)
		if erro != "" {
			continue
		}
		if m.status < 400 || m.status >= 500 {
			continue
		}
		sev, extra := "med", ""
		if it := r.porNome["hdr:"+c+"(raiz)"]; it != nil && it.veredito == vProva {
			sev = "high"
			extra = " E a mesma família entregou o recurso protegido nesta corrida."
		}
		r.extras = append(r.extras, evt{
			"ftype": "acl-header-path-honrado", "sev": sev,
			"title": "a aplicação roteia por " + c + " (provado por sonda reversa)",
			"detail": fmt.Sprintf("`GET / HTTP/1.1` responde %s, mas com `%s: %s` a resposta vira %s. "+
				"O alvo devolveu 4xx para um caminho que NÃO estava na request-line — só pode tê-lo "+
				"lido do cabeçalho. Isso é o mecanismo, provado antes de qualquer tentativa de "+
				"exploração: a ACL da borda casa a request-line e a aplicação roteia por outra coisa.%s",
				r.ctl.raiz, c, fantasma, m, extra),
			"url": r.alvo.Esquema + "://" + r.alvo.Autoridade + "/", "alvo": c,
			"cmds": []string{comandoCurl(r.alvo, p),
				fmt.Sprintf("curl -i -sk --path-as-is -H %s %s", citar(c+": "+r.alvo.Caminho),
					citar(r.alvo.Esquema+"://"+r.alvo.Autoridade+"/"))},
		})
	}
}

func (r *relatorio) sondaEscrita(ctx context.Context, s *sessao, nonce8 string) {
	pai := r.alvo.Pai
	if pai == "" {
		pai = ""
	}
	caminho := pai + "/aclbypass-" + nonce8 + ".txt"

	antes := Base(r.alvo)
	antes.AlvoCru = caminho
	mAntes, erro := s.enviar(ctx, antes)
	if erro != "" {
		return
	}
	if mAntes.status >= 200 && mAntes.status < 300 {
		r.sondasNaoRodadas = append(r.sondasNaoRodadas,
			"sonda de escrita (o irmão de nonce "+caminho+" JÁ responde 2xx: o alvo responde a "+
				"qualquer nome e a prova de escrita não valeria nada)")
		return
	}

	put := Base(r.alvo)
	put.Metodo, put.AlvoCru = "PUT", caminho
	put.Corpo = nil
	mPut, erro := s.enviar(ctx, put)
	if erro != "" {
		return
	}
	depois, erro2 := s.enviar(ctx, antes)
	limpou := false
	del := Base(r.alvo)
	del.Metodo, del.AlvoCru = "DELETE", caminho
	if mDel, e := s.enviar(ctx, del); e == "" && mDel.status >= 200 && mDel.status < 400 {
		limpou = true
	}
	if erro2 != "" || depois.status < 200 || depois.status >= 300 {
		r.sondasNaoRodadas = append(r.sondasNaoRodadas,
			fmt.Sprintf("sonda de escrita (PUT devolveu %d, mas o GET de confirmação devolveu %d: "+
				"sem leitura de volta não há prova de escrita)", mPut.status, depois.status))
		return
	}
	limpeza := "o DELETE de limpeza REMOVEU o arquivo."
	if !limpou {
		limpeza = "A LIMPEZA FALHOU — remova à mão com o comando abaixo."
	}
	r.extras = append(r.extras, evt{
		"ftype": "acl-escrita-aceita", "sev": "high",
		"title": "PUT aceito sem credencial no diretório protegido",
		"detail": fmt.Sprintf("antes do teste, `GET %s` devolvia %d. Um `PUT %s` de 0 byte, sem "+
			"credencial nenhuma, devolveu %d — e o `GET` seguinte devolveu %s, lendo de volta um "+
			"nome que EU sorteei nesta execução. %s",
			caminho, mAntes.status, caminho, mPut.status, depois, limpeza),
		"url": r.alvo.Esquema + "://" + r.alvo.Autoridade + caminho, "alvo": caminho,
		"cmds": []string{
			fmt.Sprintf("curl -i -sk --path-as-is -X PUT --data-raw '' %s",
				citar(r.alvo.Esquema+"://"+r.alvo.Autoridade+caminho)),
			fmt.Sprintf("curl -i -sk --path-as-is -X DELETE %s   # limpeza",
				citar(r.alvo.Esquema+"://"+r.alvo.Autoridade+caminho)),
		},
	})
}

func (r *relatorio) fase2(ctx context.Context, s *sessao, feitos []*item, nonceAlvo Alvo) {
	var moveram []*item
	for _, it := range feitos {
		if it.veredito == vMovimento || it.veredito == vProva {
			moveram = append(moveram, it)
		}
	}
	if len(moveram) > 6 {
		moveram = moveram[:6]
	}
	var pares [][2]Mut
	for i := 0; i < len(moveram); i++ {
		for j := i + 1; j < len(moveram); j++ {
			if moveram[i].familia == moveram[j].familia {
				continue
			}
			pares = append(pares, [2]Mut{moveram[i].muts[0], moveram[j].muts[0]})
		}
	}
	if len(pares) == 0 {
		return
	}
	r.combos = len(pares)
	var alvos, nonces []*item
	for _, par := range pares {
		nome := par[0].Nome + " + " + par[1].Nome
		alvos = append(alvos, &item{muts: par[:], nome: nome, familia: par[0].Familia,
			pedido: Montar(r.alvo, montarInjecaoCache, par[0], par[1]), ctlNeg: -1})
		nonces = append(nonces, &item{muts: par[:], nome: nome, familia: par[0].Familia,
			pedido: Montar(nonceAlvo, montarInjecaoCache, par[0], par[1]), ctlNeg: -1})
	}
	s.rajada(ctx, nonces)
	envenenada := map[string]bool{}
	for _, it := range nonces {
		if it.erro == "" && it.m.status >= 200 && it.m.status < 300 {
			envenenada[it.nome] = true
		}
	}
	s.rajada(ctx, alvos)
	for i, it := range alvos {
		it.envenenada = envenenada[it.nome]
		if nonces[i].erro == "" {
			it.ctlNeg = nonces[i].m.status
		}
		r.triar(it)
		r.itens = append(r.itens, it)
	}
}

func (r *relatorio) imprimir() {
	sort.SliceStable(r.itens, func(i, j int) bool {
		return pesoVeredito(r.itens[i].veredito) < pesoVeredito(r.itens[j].veredito)
	})

	var linhas []*item
	for _, it := range r.itens {
		if r.o.verbose || (it.veredito != vBloqueada && it.veredito != vDescartada) {
			linhas = append(linhas, it)
		}
		r.emitirMut(it)
	}

	if len(linhas) > 0 {
		diga("%-40s %-7s %-8s %-8s %s", "mutação", "status", "bytes", "ctl_neg", "veredito")
		for _, it := range linhas {
			st, tam := "-", "-"
			if it.erro == "" {
				st = fmt.Sprint(it.m.status)
				if it.m.semCorpo {
					tam = "s/corpo"
				} else {
					tam = fmt.Sprint(it.m.tam)
				}
			}
			cn := "-"
			if it.ctlNeg >= 0 {
				cn = fmt.Sprint(it.ctlNeg)
			}
			diga("%-40s %-7s %-8s %-8s %s", corta(it.nome, 40), st, tam, cn, it.veredito)
		}
		diga("")
	}

	achou := 0
	for _, it := range r.itens {
		if it.ftype == "" {
			continue
		}
		achou++
		diga("[%s] %s — %s", strings.ToUpper(it.sev), it.ftype, it.titulo)
		diga("    %s", it.detalhe)
		url := r.alvo.Esquema + "://" + r.alvo.Autoridade
		if strings.HasPrefix(it.pedido.AlvoCru, "/") {
			url += it.pedido.AlvoCru
		} else {
			url += r.alvo.Caminho
		}
		cmds := []string{comandoRepro(r.o)}
		if c := comandoCurl(r.alvo, it.pedido); c != "" {
			cmds = append([]string{c}, cmds...)
		}
		emit("finding", evt{"ftype": it.ftype, "sev": it.sev, "title": it.titulo,
			"detail": it.detalhe, "url": url, "alvo": it.nome, "cmds": cmds})
		diga("")
	}
	for _, e := range r.extras {
		achou++
		diga("[%s] %s — %s", strings.ToUpper(e["sev"].(string)), e["ftype"], e["title"])
		diga("    %s", e["detail"])
		diga("")
		emit("finding", e)
	}
	achou += r.agregados()

	if achou == 0 {
		diga("nenhuma mutação entregou o recurso protegido.")
	}
}

func (r *relatorio) agregados() int {
	n := 0
	var diverg []string
	for _, it := range r.itens {
		if it.ftype != "" || it.veredito != vMovimento {
			continue
		}
		if it.familia != famCaminho && it.familia != famLinha {
			continue
		}
		if it.m.status >= 200 && it.m.status < 300 {
			continue
		}
		if it.ctlNeg >= 0 && it.ctlNeg == it.m.status {
			continue
		}
		diverg = append(diverg, fmt.Sprintf("%s→%d", it.nome, it.m.status))
	}
	if len(diverg) > 0 {
		sort.Strings(diverg)
		det := fmt.Sprintf("a requisição intocada devolve %s, mas %d mutações de caminho/linha recebem "+
			"outro status sem entregar conteúdo: %s. Borda e aplicação discordam sobre o mesmo "+
			"caminho — a mutação escapou da regra que nega e chegou a outra camada. Não é bypass de "+
			"conteúdo, é SUPERFÍCIE: é sobre esta divergência que cache poisoning e request "+
			"smuggling se constroem, e por isso ela sai como achado próprio em vez de se perder.",
			r.ctl.base, len(diverg), strings.Join(diverg, ", "))
		diga("[MED] acl-normalizacao-divergente — borda e aplicação discordam do mesmo caminho")
		diga("    %s", det)
		diga("")
		emit("finding", evt{"ftype": "acl-normalizacao-divergente", "sev": "med",
			"title": "borda e aplicação discordam sobre o mesmo caminho", "detail": det,
			"url":  r.alvo.Esquema + "://" + r.alvo.Autoridade + r.alvo.Caminho,
			"alvo": r.alvo.Caminho, "cmds": []string{comandoRepro(r.o) + " -eixo path -v"}})
		n++
	}

	post := r.porNome["verbo:POST"]
	if post == nil || post.erro != "" {
		return n
	}
	var over []string
	for _, it := range r.itens {
		if it.familia != famOverride || it.erro != "" || it.ftype != "" {
			continue
		}
		if it.m.status != post.m.status || !it.m.mesmoCorpo(post.m) {
			over = append(over, fmt.Sprintf("%s→%s", it.nome, it.m))
		}
	}
	if len(over) > 0 {
		sort.Strings(over)
		det := fmt.Sprintf("um POST simples neste caminho devolve %s, mas com o cabeçalho de override a "+
			"resposta muda: %s. A aplicação está honrando o método sobrescrito — a prova é a "+
			"mudança de comportamento que SÓ o método sobrescrito produz, não o fato de o "+
			"cabeçalho ter sido aceito. Consequência: uma ACL escrita por método (`limit_except`, "+
			"`if ($request_method = …)`) é contornável mandando o verbo permitido no fio e o "+
			"proibido no cabeçalho.", post.m, strings.Join(over, ", "))
		diga("[MED] acl-override-aceito — o método sobrescrito por cabeçalho é honrado")
		diga("    %s", det)
		diga("")
		emit("finding", evt{"ftype": "acl-override-aceito", "sev": "med",
			"title": "a aplicação honra o método sobrescrito por cabeçalho", "detail": det,
			"url":  r.alvo.Esquema + "://" + r.alvo.Autoridade + r.alvo.Caminho,
			"alvo": strings.Split(over[0], "→")[0],
			"cmds": []string{comandoRepro(r.o) + " -eixo override -v"}})
		n++
	}
	return n
}

func pesoVeredito(v string) int {
	switch v {
	case vProva:
		return 0
	case vMovimento:
		return 1
	case vNormalizada:
		return 2
	case vErro:
		return 3
	case vDescartada:
		return 4
	default:
		return 5
	}
}

func (r *relatorio) emitirMut(it *item) {
	if !jsonOut {
		return
	}
	if !r.o.verbose && (it.veredito == vBloqueada || it.veredito == vDescartada) {
		return
	}
	e := evt{
		"url":      r.alvo.Esquema + "://" + r.alvo.Autoridade + r.alvo.Caminho,
		"familia":  it.familia,
		"mut":      it.nome,
		"req_line": escapar(it.pedido.LinhaCru()),
		"method":   it.pedido.Metodo,
		"veredito": it.veredito,
	}
	if h := cabecInjetado(it.pedido); h != "" {
		e["hdr"] = h
	}
	if it.ctlNeg >= 0 {
		e["ctl_neg"] = it.ctlNeg
	}
	if it.erro != "" {
		e["err"] = it.erro
		emit("aclmut", e)
		return
	}
	e["status"] = it.m.status
	e["ms"] = it.m.ms
	if !it.m.semCorpo {
		e["len"] = it.m.tam
		e["sim"] = SimHashHex(it.m.sim)
	}
	if it.m.titulo != "" {
		e["title"] = it.m.titulo
	}
	if it.m.ctype != "" {
		e["ctype"] = it.m.ctype
	}
	if it.m.redirect != "" {
		e["redirect"] = it.m.redirect
	}
	emit("aclmut", e)
}

func cabecInjetado(p rawreq.Pedido) string {
	for _, h := range p.Cabec {
		if strings.EqualFold(h.K, "Content-Type") || strings.EqualFold(h.K, "Depth") {
			continue
		}
		return h.K + ": " + h.V
	}
	return ""
}

func (r *relatorio) rodape(perdidas, envenenadas int, recusadas, eixosFora []string, freadas int) {
	var partes []string
	if perdidas > 0 {
		partes = append(partes, fmt.Sprintf("%d perdidas no fio", perdidas))
	}
	norm, erros, bloq, desc := 0, 0, 0, 0
	for _, it := range r.itens {
		switch it.veredito {
		case vNormalizada:
			norm++
		case vErro:
			erros++
		case vBloqueada:
			bloq++
		case vDescartada:
			desc++
		}
	}
	if envenenadas > 0 {
		partes = append(partes, fmt.Sprintf("%d mutações também devolvem 2xx no caminho de nonce", envenenadas))
	}
	if desc > 0 {
		partes = append(partes, fmt.Sprintf("%d descartadas pelos controles negativos", desc))
	}
	if norm > 0 {
		partes = append(partes, fmt.Sprintf("%d normalizadas na borda (a aplicação nunca viu a mutação)", norm))
	}
	if erros > 0 {
		partes = append(partes, fmt.Sprintf("%d com erro de transporte", erros))
	}
	if freadas > 0 {
		partes = append(partes, fmt.Sprintf("%d respostas 429/503 depois do -rate", freadas))
	}
	if len(recusadas) > 0 {
		partes = append(partes, fmt.Sprintf("%d recusadas na montagem (resolviam acima da raiz)", len(recusadas)))
	}
	if len(eixosFora) > 0 {
		partes = append(partes, "eixos não pedidos: "+strings.Join(eixosFora, ", "))
	}
	if len(r.familiasNaoRodadas) > 0 {
		partes = append(partes, "eixos não rodados por parada antecipada: "+
			strings.Join(r.familiasNaoRodadas, ", "))
	}
	partes = append(partes, r.sondasNaoRodadas...)
	partes = append(partes, r.naoTestado...)

	diga("")
	if len(partes) == 0 {
		diga("NÃO TESTADO: nada ficou de fora desta corrida.")
	} else {
		diga("NÃO TESTADO: %s.", strings.Join(partes, " · "))
	}
	cobertura := bloq + desc
	diga("   Ausência de achado aqui cobre %d das %d mutações desta corrida — e só ESTE caminho:",
		cobertura, len(r.itens))
	diga("   ACL de borda se escreve `location` por `location`, e um %s blindado convive com um",
		r.alvo.Caminho)
	diga("   %s/exportar esquecido no mesmo server{}.", strings.TrimSuffix(r.alvo.Caminho, "/"))
	if !r.ctl.temDisc {
		diga("   Sem -cred e sem -marca não houve controle positivo: toda linha 2xx saiu como")
		diga("   CANDIDATA, porque não havia corpo autoritativo com que comparar.")
	}
	if r.combos > 0 {
		diga("   Fase 2 combinou %d pares de eixos entre os que se moveram.", r.combos)
	}
}
