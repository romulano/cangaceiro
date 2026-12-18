package main

import (
	"context"
	"net/url"
	"strings"
)

var paramsCandidatos = []string{
	"next", "url", "returnTo", "return_to", "return", "continue", "dest", "destination",
	"redirect", "redirect_uri", "redirect_url", "rurl", "ref", "goto", "target", "to", "u",
}

func acharParametro(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	q := u.RawQuery
	for _, c := range paramsCandidatos {
		if temParam(q, c) {
			return c
		}
	}
	return ""
}

type resRedirect struct {
	valor    string
	hops     []hop
	location string
	via      string
	dest     destino
	externo  bool
	ambiguo  bool
	segredo  string
	coletor  bool
}

func (a *app) pedirRedirect(ctx context.Context, valor string) resRedirect {
	q := trocarParam(a.rawQuery, a.o.param, valor)
	alvo := a.authBase + "?" + q
	hops := seguirCadeia(ctx, a.cli, a.lim, a.o, pedido{metodo: "GET", url: alvo}, a.proprios)
	r := resRedirect{valor: valor, hops: hops}
	if len(hops) == 0 {
		return r
	}
	for _, h := range hops {
		if h.Location != "" {
			r.location = h.Location
			r.dest = h.Dest
			r.via = viaDoDesvio(h, h.Corpo)
			break
		}
	}
	if r.location == "" {
		u := hops[len(hops)-1]
		if m := reJS.FindSubmatch(u.Corpo); m != nil {
			r.location = strings.TrimSpace(string(m[1]))
			r.via = "js"
			r.dest = analisarDestino(r.location, hostDe(alvo))
		}
	}
	if r.location != "" {
		extGo := r.dest.Go != "" && !a.proprios[r.dest.Go]
		extW := r.dest.Whatwg != "" && !a.proprios[r.dest.Whatwg]
		r.externo = extGo && extW
		r.ambiguo = extGo != extW
		s, _, _ := segredoDe(r.location)
		r.segredo = s
		if s == "nenhum" && reSegredoLivre.MatchString(r.location) {
			r.segredo = "reset"
		}
	}
	for _, h := range hops {
		if a.o.oob != "" && strings.EqualFold(hostDe(h.URL), a.o.oob) {
			r.coletor = true
		}
	}
	return r
}

func (a *app) emitirRedirect(r resRedirect) {
	e := evt{"param": a.o.param, "valor": r.valor, "externo": r.externo, "parser_divergiu": r.ambiguo}
	if r.location != "" {
		e["location"] = r.location
		e["via"] = r.via
		e["dest_host"] = r.dest.Go
		e["dest_host_whatwg"] = r.dest.Whatwg
		e["segredo"] = r.segredo
	}
	if a.o.oob != "" {
		e["chegou_ao_coletor"] = r.coletor
	}
	emit("redirect", e)
}

func (a *app) modoRedirect(ctx context.Context) {
	diga("modo    : open redirect encadeável")
	diga("alvo    : %s", a.authBase)
	diga("parâmetro: %s", a.o.param)
	diga("")

	interno := "/painel"
	if v := pegarParam(a.rawQuery, a.o.param); v != "" && strings.HasPrefix(v, "/") {
		interno = v
	}
	diga("controles")
	r1 := a.pedirRedirect(ctx, interno)
	a.emitirRedirect(r1)
	if len(r1.hops) > 0 {
		u := r1.hops[len(r1.hops)-1]
		if u.Status == 0 && u.Erro != "" {
			a.fatal = "o controle R1 não obteve resposta nenhuma do alvo: " + u.Erro
			a.pararMotivo = a.fatal
			emit("oauthctl", evt{"controle": "R1", "ok": false, "motivo": "sem resposta do alvo"})
			return
		}
	}
	if r1.location == "" || !strings.Contains(r1.location, strings.TrimPrefix(interno, "/")) {
		diga("  R1 É SINK      : NÃO — `%s` não apareceu em Location/meta/js (status %d)",
			interno, ultimoStatus(r1.hops))
		diga("")
		diga("PARANDO: `%s` não é um parâmetro de redirecionamento neste endpoint. O valor interno", a.o.param)
		diga("         legítimo não virou desvio nenhum, então nenhuma mutação provaria coisa alguma")
		diga("         aqui. NADA foi testado — isto não é \"o parâmetro é seguro\".")
		emit("oauthctl", evt{"controle": "R1", "ok": false, "status": ultimoStatus(r1.hops),
			"motivo": "o valor interno legítimo não apareceu em nenhum desvio"})
		emit("finding", evt{"ftype": "oauth-oraculo-cego", "sev": "info",
			"title": "parâmetro " + a.o.param + " não é sink de redirecionamento",
			"detail": "o controle R1 falhou: `" + interno + "` não voltou em Location, meta refresh nem " +
				"location.href. A ferramenta parou sem testar.", "url": a.authBase, "alvo": a.o.param})
		return
	}
	diga("  R1 É SINK      : sim — via %s, Location: %s", r1.via, cortar(r1.location, 110))
	emit("oauthctl", evt{"controle": "R1", "ok": true, "status": ultimoStatus(r1.hops), "via": r1.via})
	if p := refPolicy(r1.hops); p != "" {
		diga("  Referrer-Policy: %s — vazamento de link por `Referer` já não acontece neste alvo.", p)
	}

	const lixo = "zz9f7k"
	r2 := a.pedirRedirect(ctx, lixo)
	a.emitirRedirect(r2)
	if r2.location != "" && strings.Contains(r2.location, lixo) {
		diga("  R2 NÃO É CRU   : NÃO — `%s` (que não tem forma de URL) voltou dentro do Location", lixo)
		diga("")
		diga("PARANDO: qualquer string vira Location aqui. O que existe é REFLEXÃO CRUA, não")
		diga("         validação burlada — e reportar as mutações como bypass seria inflar.")
		emit("oauthctl", evt{"controle": "R2", "ok": false, "status": ultimoStatus(r2.hops),
			"motivo": "valor sem forma de URL apareceu no Location"})
		a.relatar("redirect-reflexao-crua", "info", "o parâmetro reflete qualquer string no Location",
			"`"+a.o.param+"="+lixo+"` produziu `"+cortar(r2.location, 160)+"`. Não há validação para burlar: "+
				"o valor entra cru. O achado é sobre o desenho, e o desvio para fora é consequência trivial.",
			a.authBase, a.o.param)
		return
	}
	diga("  R2 NÃO É CRU   : sim — `%s` foi recusado (o parâmetro valida, não reflete)", lixo)
	emit("oauthctl", evt{"controle": "R2", "ok": true, "status": ultimoStatus(r2.hops)})

	diga("")
	diga("mutações")
	achou, rodadas := 0, 0
	muts := gerarMatriz("https://"+a.evilBase()+"/cb", a.evil, nonceHex(), "", a.familias)
	for _, m := range muts {
		if ctx.Err() != nil {
			break
		}
		rodadas++
		r := a.pedirRedirect(ctx, m.Valor)
		a.emitirRedirect(r)
		switch {
		case r.location == "":
			diga("  %-12s %-52s → sem desvio", m.Slug(), cortar(m.Valor, 52))
		case (r.externo || r.ambiguo) && r.segredo != "nenhum" && r.segredo != "":
			achou++
			a.relatar("redirect-vaza-segredo", "high", "o desvio para fora LEVA segredo junto",
				"`"+a.o.param+"="+m.Valor+"` produziu `"+cortar(r.location, 200)+"`: o destino é `"+
					r.dest.Whatwg+"`, fora do alvo, e a URL carrega `"+r.segredo+"`. Isto não é um "+
					"redirecionamento inconveniente — é entrega de credencial.", a.authBase, m.Valor)
		case r.externo || r.ambiguo:
			achou++
			sev, tit := "low", "open redirect"
			det := "`" + a.o.param + "=" + m.Valor + "` → `" + cortar(r.location, 200) + "` (via " + r.via +
				"). Destino `" + r.dest.Whatwg + "`, fora do alvo. Nasce `low` de propósito: sozinho isto " +
				"vale pouco. O que o torna caro é o encadeamento — passe este caminho em `-chain` para a " +
				"matriz de redirect_uri e ele fura uma allowlist CORRETA a partir da origem legítima."
			if r.via == "js" {
				sev, tit = "med", "desvio para fora feito por JavaScript (candidata)"
				det += " O desvio só existe depois do JS: esta ferramenta não executa JavaScript, " +
					"então isto é CANDIDATA — confirme com o navcap ou o navegador."
				a.relatar("oauth-redirect-candidata", sev, tit, det, a.authBase, m.Valor)
				break
			}
			if r.dest.Divergiu {
				sev = "med"
				det += " ATENÇÃO: net/url resolve `" + r.dest.Go + "` e a regra do navegador resolve `" +
					r.dest.Whatwg + "` — por isso este achado sobe de `low` para `med`, e por isso a " +
					"URL tem de ser aberta no navegador antes de reportar."
			}
			a.relatar("open-redirect", sev, tit, det, a.authBase, m.Valor)
		default:
			diga("  %-12s %-52s → desvio interno (%s)", m.Slug(), cortar(m.Valor, 52), r.dest.Whatwg)
		}
	}
	if achou == 0 {
		diga("")
		diga("nenhuma das %d mutações executadas saiu do alvo. O parâmetro valida o destino —", rodadas)
		diga("nas famílias testadas (%s), e só nelas.", a.o.matriz)
	}
}

func (a *app) evilBase() string { return a.evil }

func refPolicy(hops []hop) string {
	for _, h := range hops {
		if h.RefPol != "" {
			return h.RefPol
		}
	}
	return ""
}
