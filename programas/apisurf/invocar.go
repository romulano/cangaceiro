package main

import (
	"fmt"
	"sort"
	"strings"
)

func (e *execucao) invocarTudo() {
	base := baseDe(e.o.url)
	if !jsonOut {
		fmt.Println("\ncontroles (medidos ANTES de qualquer invocação)")
	}

	rotaC1 := "/"
	if len(e.rotas) > 0 {
		rotaC1 = e.rotas[0]
	}
	if !e.o.acoes || len(e.acoes) == 0 {
		if !jsonOut {
			fmt.Println("  C1/C2 não se aplicam: nenhuma Server Action minerada (sem -acoes, ou o bundle não tem)")
		}
	}
	if e.o.acoes && len(e.acoes) > 0 {
		medirC1(e.ctx, e.cl, base, rotaC1, e.ctrl)
		if !jsonOut {
			fmt.Println("  " + e.ctrl.textoC1())
		}
		emit("log", evt{"msg": e.ctrl.textoC1()})
	}

	if e.o.acoes && len(e.acoes) > 0 && e.ctrl.C1OK {
		medirC2(e.ctx, e.cl, base, e.acaoParaC2(), e.ident, e.ctrl)
		if !jsonOut {
			fmt.Println("  " + e.ctrl.textoC2())
		}
		emit("log", evt{"msg": e.ctrl.textoC2()})
	}

	switch {
	case !e.o.acoes || len(e.acoes) == 0:
	case !e.ctrl.C1OK:
		parar(e.o, e.ctrl.C1Motivo+" — NENHUMA das "+fmt.Sprint(len(e.acoes))+" Server Actions foi invocada")
		for _, a := range e.acoes {
			if a.Why == "" {
				a.Why = "C1 falhou: " + e.ctrl.C1Motivo
			}
		}
		e.achado(evt{"ftype": "api-oraculo-inutil", "sev": "info",
			"title":  "C1 falhou: id de ação inventado não é distinguível de ação real",
			"detail": e.ctrl.C1Motivo + ". Toda invocação daqui em diante seria ruído; as ações mineradas ficam NÃO TESTADAS.",
			"url":    juntarURL(base, rotaC1), "alvo": rotaC1})
	default:
		e.rodarAcoes(base)
	}

	e.rodarRotas(base)

	if e.o.cve {
		e.rodarCVE(base)
	}
}

func (e *execucao) acaoParaC2() *Acao {
	for _, a := range e.acoes {
		if a.Denied == "" && strings.HasPrefix(a.Args, "[{") {
			return a
		}
	}
	return nil
}

func argsCandidatos(a *Acao) []string {
	vistos := map[string]bool{}
	var out []string
	add := func(s string) {
		if s == "" || vistos[s] {
			return
		}
		vistos[s] = true
		out = append(out, s)
	}
	add(a.Args)
	add("[]")
	add("[{}]")
	return out
}

func (e *execucao) rodarAcoes(base string) {
	if !jsonOut {
		fmt.Printf("\ninvocação de Server Action (%d ação/ões, uma requisição por identidade)\n", len(e.acoes))
	}
	for _, a := range e.acoes {
		if a.Denied != "" {
			if !jsonOut {
				fmt.Printf("  %-28s RECUSADA (%s) — nenhuma requisição saiu\n", a.rotulo(), a.Denied)
			}
			e.naoTest = append(e.naoTest, a.rotulo()+": "+a.Why)
			continue
		}
		e.invocarAcaoCompleta(base, a)
	}
}

func (e *execucao) invocarAcaoCompleta(base string, a *Acao) {
	rotas := append([]string{a.Rota}, e.outrasRotas(a.Rota)...)
	var melhor leituraFlight
	var melhorResp resposta
	melhorArgs, rotaUsada := "", ""
	digestsSo := 0
	statusDigest := 0
	tentativas := 0
	reconhecidaEm := ""

	if !jsonOut && len(a.Prev) > 0 {
		fmt.Printf("  %-28s previu: %s\n", a.rotulo(), strings.Join(a.Prev, ", "))
	}

	for _, rota := range rotas {
		reconhecida := false
		for _, args := range argsCandidatos(a) {
			if e.ctx.Err() != nil {
				return
			}
			tentativas++
			r, l := invocarAcao(e.ctx, e.cl, base, rota, a.ID, args, nil)
			a.Tentadas = append(a.Tentadas, fmt.Sprintf("%s %s -> %d %s", rota, args, r.Status, l.Classe))
			if e.o.verbose && !jsonOut {
				fmt.Printf("      %s %s -> %d %s %s\n", rota, args, r.Status, l.Classe, l.Amostra)
			}
			if l.Classe != classInexistente && l.Classe != classErroRede {
				reconhecida = true
				if reconhecidaEm == "" {
					reconhecidaEm = rota
				}
			}
			if l.Classe == classDigest {
				digestsSo++
				statusDigest = r.Status
			}
			if l.Classe == classDado || l.Classe == classSemDado {
				melhor, melhorResp, melhorArgs, rotaUsada = l, r, args, rota
				break
			}
		}
		if reconhecida {
			break
		}
		if len(rotas) > 1 && e.o.verbose && !jsonOut {
			fmt.Printf("      %s não reconheceu a ação; retentando na próxima rota\n", rota)
		}
	}

	a.RotaUsada = rotaUsada
	if melhorResp.Status == 0 && statusDigest > 0 {
		a.AnonStatus, a.AnonClass = statusDigest, classDigest
	}
	if melhorResp.Status > 0 {
		a.AnonStatus, a.AnonClass = melhorResp.Status, melhor.Classe
		a.Keys = melhor.Chaves
	}
	if a.File != "" && melhorResp.Status > 0 {
		e.corpus.gravarResposta(a.File, melhorResp)
	}

	if melhor.Classe != classDado && melhor.Classe != classSemDado {
		naoAchou := 0
		for _, t := range a.Tentadas {
			if strings.HasSuffix(t, classInexistente) {
				naoAchou++
			}
		}
		switch {
		case digestsSo > 0 && a.ArgSrc == "chunk":
			a.Testado = true
			a.Why = ""
			if !jsonOut {
				fmt.Printf("  %-28s anon %d digest com a assinatura do chunk (%s) — a ação executou e estourou: não é achado\n",
					a.rotulo(), statusDigest, a.Args)
			}
		case digestsSo > 0:
			a.Testado = false
			a.Why = fmt.Sprintf("ARIDADE NÃO RESOLVIDA: %s, [] e [{}] deram 500 só com digest, e a assinatura NÃO veio do chunk (argsrc=%s) — a ação pode estar estourando na desestruturação, ANTES do ponto onde vazaria. Isso é um falso negativo de autorização perfeito: parece \"a checagem de sessão me barrou\"", a.Args, a.ArgSrc)
			if !jsonOut {
				fmt.Printf("  %-28s ARIDADE NÃO RESOLVIDA (argsrc=%s) -> NÃO TESTADA\n", a.rotulo(), a.ArgSrc)
			}
		case naoAchou == len(a.Tentadas):
			a.Testado = false
			a.Why = fmt.Sprintf("NÃO TESTADA: o despachante não reconheceu a ação em %d rota(s) (%s) — 404 de ação válida na rota errada é byte a byte igual ao 404 do id inventado", len(rotas), strings.Join(rotas, ", "))
			if !jsonOut {
				fmt.Printf("  %-28s não reconhecida em %d rota(s) -> NÃO TESTADA\n", a.rotulo(), len(rotas))
			}
		default:
			a.Testado = true
			a.Why = ""
			if !jsonOut {
				fmt.Printf("  %-28s anon %d %s — sem dado devolvido\n", a.rotulo(), a.AnonStatus, naoVazio(a.AnonClass, "digest"))
			}
		}
		e.emitirAcao(a, base, melhorArgs, nil)
		if !a.Testado {
			e.naoTest = append(e.naoTest, a.rotulo()+": "+a.Why)
		}
		return
	}

	a.Testado = true

	var prev []string
	if len(e.ident) > 0 {
		r2, l2 := invocarAcao(e.ctx, e.cl, base, rotaUsada, a.ID, melhorArgs, e.ident)
		a.AuthStatus, a.AuthClass = r2.Status, l2.Classe
	}
	prev = intersecao(a.Prev, a.Keys)

	if !jsonOut {
		fmt.Printf("  %-28s anon %d %s  chaves: %s\n", a.rotulo(), a.AnonStatus, a.AnonClass, strings.Join(a.Keys, ","))
		if len(prev) > 0 && a.AnonClass == classDado {
			fmt.Printf("      CASOU a previsão: %s\n", strings.Join(prev, ", "))
		}
	}
	e.emitirAcao(a, base, melhorArgs, prev)

	cmds := []string{cmdCurlAcao(base, rotaUsada, a.ID, melhorArgs, nil)}
	if a.File != "" {
		cmds = append(cmds, cmdRacer(a.File))
	}
	switch {
	case a.AnonClass == classDado && len(prev) > 0:
		e.achado(evt{"ftype": "next-action-sem-sessao", "sev": "crit",
			"title": "Server Action executa SEM SESSÃO e devolve dado: " + a.rotulo(),
			"detail": fmt.Sprintf("previsto do sítio de chamada no chunk %s: %s. O alvo devolveu, sem cookie nenhum, as chaves %s — e %s casaram com a previsão. O id (%s) é uma string de 40 hex recuperada de um arquivo estático: não se adivinha, não se fuzza e não está em wordlist. Amostra: %s",
				a.Chunk, strings.Join(a.Prev, ", "), strings.Join(a.Keys, ", "), strings.Join(prev, ", "), a.ID, melhor.Amostra),
			"url": juntarURL(base, rotaUsada), "alvo": a.ID, "cmds": cmds})
	case a.AnonClass == classDado:
		e.achado(evt{"ftype": "next-action-sem-sessao", "sev": "high",
			"title": "Server Action executa SEM SESSÃO e devolve dado: " + a.rotulo(),
			"detail": fmt.Sprintf("sem cookie nenhum, o alvo devolveu as chaves %s. Não houve chave prevista do sítio de chamada para confirmar (namesrc %s, argsrc %s), por isso high e não crit. Amostra: %s",
				strings.Join(a.Keys, ", "), a.NomeSrc, a.ArgSrc, melhor.Amostra),
			"url": juntarURL(base, rotaUsada), "alvo": a.ID, "cmds": cmds})
	case a.AnonClass == classSemDado:
		e.achado(evt{"ftype": "next-action-anon-sem-dado", "sev": "med",
			"title": "Server Action executa sem sessão, sem devolver dado: " + a.rotulo(),
			"detail": fmt.Sprintf("%d anônimo com flight de resposta (%s) e nenhum valor de substância. É FATO, não necessariamente achado: pode ser revalidação de cache, e o único ângulo de impacto seria volume — que costuma estar fora de escopo como DoS.",
				a.AnonStatus, strings.Join(a.Keys, ",")),
			"url": juntarURL(base, rotaUsada), "alvo": a.ID, "cmds": cmds})
	}
}

func (e *execucao) emitirAcao(a *Acao, base, args string, prev []string) {
	ev := evt{"id": a.ID, "namesrc": a.NomeSrc, "idsrc": a.IDSrc, "route": a.Rota,
		"chunk": a.Chunk, "argsrc": a.ArgSrc, "tested": a.Testado}
	if a.Nome != "" {
		ev["name"] = a.Nome
	}
	if args != "" {
		ev["args"] = args
	}
	if len(a.Prev) > 0 {
		ev["predicted"] = a.Prev
	}
	if a.AnonStatus > 0 {
		ev["anon_status"] = a.AnonStatus
	}
	if a.AnonClass != "" {
		ev["anon_class"] = a.AnonClass
	}
	if a.AuthStatus > 0 {
		ev["auth_status"] = a.AuthStatus
	}
	if a.AuthClass != "" {
		ev["auth_class"] = a.AuthClass
	}
	if len(a.Keys) > 0 {
		ev["keys"] = a.Keys
	}
	if len(prev) > 0 {
		ev["predicted_hit"] = prev
	}
	if a.Why != "" {
		ev["why"] = a.Why
	}
	if a.RotaUsada != "" {
		ev["route_used"] = a.RotaUsada
	}
	if a.File != "" {
		ev["file"] = a.File
	}
	emit("action", ev)
}

func (e *execucao) outrasRotas(atual string) []string {
	var out []string
	for _, r := range e.rotas {
		if r != atual {
			out = append(out, r)
		}
	}
	if atual != "/" {
		out = append(out, "/")
	}
	return out
}

func (e *execucao) rodarRotas(base string) {
	var alvos []*Endpoint
	for _, ep := range e.eps {
		if ep.Source == "har" || ep.Source == "navcap" {
			continue
		}
		alvos = append(alvos, ep)
	}
	if len(alvos) == 0 {
		return
	}
	if !jsonOut {
		fmt.Printf("\nrotas: %d candidata(s), cada uma medida contra o \"não\" do seu prefixo\n", len(alvos))
	}
	prefixos := map[string]bool{}
	for _, ep := range alvos {
		prefixos[prefixoDe(ep.Path)] = true
	}
	var ps []string
	for p := range prefixos {
		ps = append(ps, p)
	}
	sort.Strings(ps)
	for _, p := range ps {
		b := medirC3(e.ctx, e.cl, base, p, e.ctrl)
		if !jsonOut {
			fmt.Println("  " + b.texto())
		}
		emit("log", evt{"msg": b.texto()})
	}

	for _, ep := range alvos {
		if e.ctx.Err() != nil {
			return
		}
		pref := prefixoDe(ep.Path)
		b := e.ctrl.C3[pref]
		ep.Prefixo = pref
		switch {
		case casaRadical(ep.Path, radicaisFinanceiros) != "":
			ep.Testado, ep.Why = false, "deny-list financeira por caminho (radical \""+casaRadical(ep.Path, radicaisFinanceiros)+"\"): extraída e listada, NUNCA invocada"
			continue
		case b == nil || !b.TemOrac:
			ep.Testado, ep.Why = false, "prefixo "+pref+" sem oráculo: "+motivoOu(b)
			b2 := b
			if b2 != nil {
				b2.Rotas = append(b2.Rotas, ep.Method+" "+ep.Path)
			}
			continue
		case len(ep.Falta) > 0:
			ep.Testado = false
			ep.Why = "sem identificador real para {" + strings.Join(ep.Falta, "},{") + "} — a rota NÃO foi preenchida com um valor inventado"
			continue
		case ep.Method == "PUT" || ep.Method == "PATCH" || ep.Method == "DELETE":
			ep.Testado, ep.Why = false, "método de escrita ("+ep.Method+") não é enviado: o que se prova com leitura já é achado"
			continue
		}
		var hdrs []hdrKV
		hdrs = append(hdrs, ep.Headers...)
		hdrs = append(hdrs, e.ident...)
		if ep.CType != "" {
			hdrs = append(hdrs, hdrKV{"Content-Type", ep.CType})
		}
		r := e.cl.fazer(e.ctx, ep.Method, juntarURL(base, ep.caminhoResolvido()), hdrs, ep.Body)
		if r.Err != nil {
			ep.Testado, ep.Why = false, "erro de rede: "+r.Err.Error()
			continue
		}
		ep.Testado = true
		ep.Status, ep.Len, ep.Title, ep.Sim, ep.MS = r.Status, r.Len, r.Title, r.Sim, r.MS
		if ep.File != "" {
			e.corpus.gravarResposta(ep.File, r)
		}
		if mesmaCara(r, b.Amostras[0]) {
			continue
		}
		if r.Status < 200 || r.Status >= 300 {
			continue
		}
		if len(ep.RespProps) == 0 {
			continue
		}
		chaves := chavesTopo(r.Corpo)
		if !contemTodas(chaves, ep.RespProps) {
			continue
		}
		poluido := false
		for _, amostra := range b.Amostras {
			if len(intersecao(ep.RespProps, chavesTopo(amostra.Corpo))) > 0 {
				poluido = true
			}
		}
		if poluido {
			continue
		}
		u := juntarURL(base, ep.caminhoResolvido())
		cmds := []string{"curl -s -i " + aspas(u), cmdAuthzprobe(u, e.ident)}
		if ep.File != "" {
			cmds = append(cmds, cmdRacer(ep.File))
		}
		e.achado(evt{"ftype": "api-spec-rota-fantasma", "sev": "med",
			"title": "rota da spec servida e ausente de qualquer wordlist: " + ep.Method + " " + ep.Path,
			"detail": fmt.Sprintf("o alvo respondeu %d e as chaves de topo do corpo (%s) contêm as properties do responses.200 do documento (%s). Os três caminhos impossíveis de %s não contêm nenhuma delas. O nome dos campos veio do DOCUMENTO, não do alvo — o alvo devolvendo aqueles nomes prova que a rota é viva e que aquele schema é o real. Identificador usado: %s",
				r.Status, strings.Join(chaves, ","), strings.Join(ep.RespProps, ","), pref, mapaTexto(ep.Usados)),
			"url": u, "alvo": ep.Path, "cmds": cmds})
	}

	for _, p := range ps {
		b := e.ctrl.C3[p]
		if b == nil || b.TemOrac || len(b.Rotas) == 0 {
			continue
		}
		parar(e.o, fmt.Sprintf("em %s: %s — %d rota(s) ficam NÃO TESTADAS", p, b.Motivo, len(b.Rotas)))
		e.achado(evt{"ftype": "api-oraculo-inutil", "sev": "info",
			"title":  "C3 falhou em " + p + ": prefixo sem oráculo negativo",
			"detail": b.Motivo + fmt.Sprintf(". %d rota(s) do prefixo ficam NÃO TESTADAS: %s", len(b.Rotas), strings.Join(b.Rotas, ", ")),
			"url":    juntarURL(base, p), "alvo": p})
	}
}

func motivoOu(b *baselinePrefixo) string {
	if b == nil {
		return "baseline não medida"
	}
	return b.Motivo
}

func chavesTopo(corpo string) []string {
	var v any
	if err := jsonUnmarshalNum(corpo, &v); err != nil {
		return nil
	}
	if arr, ok := v.([]any); ok && len(arr) > 0 {
		v = arr[0]
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func contemTodas(tem, quer []string) bool {
	if len(quer) == 0 {
		return false
	}
	set := map[string]bool{}
	for _, t := range tem {
		set[t] = true
	}
	for _, q := range quer {
		if !set[q] {
			return false
		}
	}
	return true
}

func mapaTexto(m map[string]string) string {
	if len(m) == 0 {
		return "(nenhum)"
	}
	var out []string
	for k, v := range m {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

func (e *execucao) rodarCVE(base string) {
	if !jsonOut {
		fmt.Printf("\nCVE-2025-29927 (x-middleware-subrequest): 1 requisição a mais por rota, jamais um laço\n")
	}
	for _, rota := range e.rotas {
		if e.ctx.Err() != nil {
			return
		}
		bl := e.cl.fazer(e.ctx, "GET", juntarURL(base, rota), nil, "")
		if bl.Err != nil {
			continue
		}
		for _, f := range formatosMiddleware {
			r := e.cl.fazer(e.ctx, "GET", juntarURL(base, rota), []hdrKV{{"x-middleware-subrequest", f}}, "")
			if r.Err != nil {
				continue
			}
			igual := r.Status == bl.Status && r.Len == bl.Len
			if !jsonOut {
				res := "refutado (mesmo status e mesmo tamanho)"
				if !igual {
					res = fmt.Sprintf("DIFERENTE: baseline %d/%dB -> %d/%dB", bl.Status, bl.Len, r.Status, r.Len)
				}
				fmt.Printf("  %-12s %-52s %s\n", rota, f, res)
			}
			if igual {
				continue
			}
			e.achado(evt{"ftype": "next-middleware-bypass", "sev": "crit",
				"title": "CVE-2025-29927: x-middleware-subrequest atravessa o middleware em " + rota,
				"detail": fmt.Sprintf("baseline anônima %d com %d bytes; com x-middleware-subrequest: %s o alvo respondeu %d com %d bytes. A comparação é de CORPO, não só de status — status igual com corpo igual é refutação, e foi o que a faraday mediu em row.pro.",
					bl.Status, bl.Len, f, r.Status, r.Len),
				"url": juntarURL(base, rota), "alvo": rota,
				"cmds": []string{"curl -s -i " + aspas(juntarURL(base, rota)) + " -H " + aspas("x-middleware-subrequest: "+f)}})
			break
		}
	}
}

func (e *execucao) achado(ev evt) {
	e.achados++
	emit("finding", ev)
	if jsonOut {
		return
	}
	fmt.Printf("\n  [%s] %s\n", ev["sev"], ev["title"])
	if d, ok := ev["detail"].(string); ok {
		fmt.Printf("        %s\n", quebrar(d, 92, "        "))
	}
	if cs, ok := ev["cmds"].([]string); ok {
		for _, c := range cs {
			fmt.Printf("        $ %s\n", c)
		}
	}
}

func (e *execucao) encerrar() {
	base := baseDe(e.o.url)
	visto, total, cegos, oraculo, motivo := e.coberturaChunk()
	nCegos := len(cegos)
	if total < 0 {
		emit("cobertura", evt{"alvo": "chunks", "testados": visto, "nao_testados": nCegos,
			"cegos": cegos, "motivo": motivo, "oraculo": oraculo})
	} else {
		emit("cobertura", evt{"alvo": "chunks", "testados": visto, "nao_testados": nCegos,
			"cegos": cegos, "motivo": motivo, "oraculo": oraculo})
	}

	testadas, naoTestadas := 0, 0
	var cegasAcao []string
	for _, a := range e.acoes {
		if a.Testado {
			testadas++
		} else {
			naoTestadas++
			cegasAcao = append(cegasAcao, a.rotulo())
		}
	}
	if len(e.acoes) > 0 {
		orc := "valido"
		if !e.ctrl.C1OK {
			orc = "invalido"
		}
		if !e.o.invocar {
			orc = "cego"
		}
		emit("cobertura", evt{"alvo": "server-actions", "testados": testadas, "nao_testados": naoTestadas,
			"cegos": cegasAcao, "oraculo": orc,
			"motivo": motivoAcoes(e)})
	}

	for pref, b := range e.ctrl.C3 {
		t, nt := 0, 0
		var cg []string
		for _, ep := range e.eps {
			if ep.Prefixo != pref {
				continue
			}
			if ep.Testado {
				t++
			} else {
				nt++
				cg = append(cg, ep.Method+" "+ep.Path)
			}
		}
		orc := "valido"
		if !b.TemOrac {
			orc = "invalido"
		}
		mt := b.Motivo
		if mt == "" {
			mt = "prefixo com oráculo negativo medido em 3 caminhos impossíveis"
		}
		emit("cobertura", evt{"alvo": pref, "testados": t, "nao_testados": nt,
			"cegos": cg, "motivo": mt, "oraculo": orc})
	}

	if !jsonOut {
		fmt.Printf("\n%s\n", strings.Repeat("─", 78))
		fmt.Printf("%d achado(s).\n", e.achados)
	}

	var linhas []string
	for _, ep := range e.eps {
		if ep.Source == "har" || ep.Source == "navcap" || ep.Testado || ep.Why == "" {
			continue
		}
		linhas = append(linhas, ep.Method+" "+ep.Path+" — "+ep.Why)
	}
	for _, a := range e.acoes {
		if a.Testado || a.Why == "" {
			continue
		}
		linhas = append(linhas, "acao "+a.rotulo()+" — "+a.Why)
	}
	if !e.o.invocar {
		linhas = append(linhas, "TODA a superfície — -invocar desligada: nada foi enviado ao alvo além do GET dos bundles")
	}
	if nCegos > 0 {
		linhas = append(linhas, fmt.Sprintf("%d chunk(s)/rota(s) não minerados — %s", nCegos, motivo))
	}
	if len(e.ident) == 0 {
		linhas = append(linhas, "superfície minerada ANÔNIMA — o bundle logado pode ter rotas e ações que este não tem (use -como)")
	}
	if fre, iv := e.lim.resumo(); fre > 0 {
		linhas = append(linhas, fmt.Sprintf("%d resposta(s) sob rate limit do alvo (intervalo final %s) — 429 é ausência de teste, não ausência de vulnerabilidade", fre, iv))
	}
	linhas = append(linhas, e.naoTest...)
	linhas = dedup(linhasSemPrefixoRepetido(linhas))

	if !jsonOut {
		fmt.Println("\nNÃO TESTADO (regra 3: \"nada encontrado\" não é \"é seguro\")")
		for _, l := range linhas {
			fmt.Println("  · " + l)
		}
	}
	e.achado(evt{"ftype": "api-superficie-nao-testada", "sev": "info",
		"title":  fmt.Sprintf("encerramento: %d item(ns) da superfície NÃO foram testados", len(linhas)),
		"detail": strings.Join(linhas, " | "),
		"url":    base, "alvo": base})

	if p, err := e.corpus.fechar(); err == nil && p != "" && !jsonOut {
		fmt.Printf("\ncorpus : %s (%d requisição/ões cruas)\n", p, e.corpus.n)
	}
	if fre, iv := e.lim.resumo(); fre > 0 {
		emit("log", evt{"msg": fmt.Sprintf("rate_limited=%d intervalo_final=%s", fre, iv), "lvl": "warn"})
	}
}

func linhasSemPrefixoRepetido(l []string) []string {
	vistos := map[string]bool{}
	for _, s := range l {
		if t := strings.TrimPrefix(s, "acao "); t != s {
			vistos[strings.Replace(t, " — ", ": ", 1)] = true
		}
	}
	out := l[:0]
	for _, s := range l {
		if vistos[s] {
			continue
		}
		out = append(out, s)
	}
	return out
}

func dedup(l []string) []string {
	vistos := map[string]bool{}
	var out []string
	for _, s := range l {
		if vistos[s] {
			continue
		}
		vistos[s] = true
		out = append(out, s)
	}
	return out
}

func motivoAcoes(e *execucao) string {
	if !e.o.invocar {
		return "-invocar desligada: as ações foram mineradas e escritas no corpus, nenhuma foi executada"
	}
	if !e.ctrl.C1OK {
		return "C1 falhou: " + e.ctrl.C1Motivo
	}
	return "ações mineradas dos chunks lidos; as não testadas trazem o motivo em cada evento action"
}

func quebrar(s string, largura int, indent string) string {
	var out []string
	linha := ""
	for _, p := range strings.Fields(s) {
		if len(linha)+len(p)+1 > largura {
			out = append(out, linha)
			linha = ""
		}
		if linha != "" {
			linha += " "
		}
		linha += p
	}
	if linha != "" {
		out = append(out, linha)
	}
	return strings.Join(out, "\n"+indent)
}
