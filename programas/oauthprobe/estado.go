package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

func verificadorPKCE() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func desafioS256(verificador string) string {
	s := sha256.Sum256([]byte(verificador))
	return base64.RawURLEncoding.EncodeToString(s[:])
}

type respTroca struct {
	Status      int
	AccessToken string
	IDToken     string
	Erro        string
	Corpo       []byte
}

func trocarCode(ctx context.Context, cli *http.Client, lim *limitador, o *opcoes,
	tokenURL, code, ruri, clientID, verificador string) respTroca {
	r := respTroca{}
	if tokenURL == "" || code == "" {
		r.Erro = "sem token_endpoint ou sem code"
		return r
	}
	corpo := "grant_type=authorization_code&code=" + escQuery(code) +
		"&redirect_uri=" + escQuery(ruri) + "&client_id=" + escQuery(clientID)
	if verificador != "" {
		corpo += "&code_verifier=" + escQuery(verificador)
	}
	if o.clientSecret != "" {
		corpo += "&client_secret=" + escQuery(o.clientSecret)
	}
	if err := lim.esperar(ctx); err != nil {
		r.Erro = err.Error()
		return r
	}
	req, err := http.NewRequestWithContext(ctx, "POST", tokenURL, strings.NewReader(corpo))
	if err != nil {
		r.Erro = err.Error()
		return r
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", o.agente)
	for _, hh := range o.headers {
		if k, v, ok := strings.Cut(hh, ":"); ok {
			req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
	resp, err := cli.Do(req)
	if err != nil {
		r.Erro = err.Error()
		return r
	}
	lim.observar(resp)
	b, _ := io.ReadAll(io.LimitReader(resp.Body, o.maxCorpo))
	resp.Body.Close()
	r.Status = resp.StatusCode
	r.Corpo = b
	r.AccessToken = valorJSON(b, "access_token")
	r.IDToken = valorJSON(b, "id_token")
	if e := valorJSON(b, "error"); e != "" {
		r.Erro = e
	}
	if r.AccessToken == "" && r.IDToken == "" && r.Erro == "" {
		r.Erro = "resposta sem access_token nem id_token"
	}
	return r
}

func lerUserinfo(ctx context.Context, cli *http.Client, lim *limitador, o *opcoes,
	url, token string) string {
	if url == "" || token == "" {
		return ""
	}
	if err := lim.esperar(ctx); err != nil {
		return ""
	}
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", o.agente)
	resp, err := cli.Do(req)
	if err != nil {
		return ""
	}
	lim.observar(resp)
	b, _ := io.ReadAll(io.LimitReader(resp.Body, o.maxCorpo))
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return ""
	}
	return identidade(b)
}

func identidadeDoIDToken(idt string) string {
	p := strings.Split(idt, ".")
	if len(p) < 2 {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(p[1])
	if err != nil {
		return ""
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return ""
	}
	return identidade(b)
}

func (a *app) confirmar(ctx context.Context, t *tentativa) bool {
	if t.Segredo == "access_token" {
		t.AccessToken = t.SegredoVal
		if a.o.userinfo {
			t.Sub = lerUserinfo(ctx, a.cli, a.lim, a.o, a.userURL, t.AccessToken)
		}
		a.registrarConta(t.Sub)
		return true
	}
	if t.Segredo == "id_token" {
		t.IDToken = t.SegredoVal
		t.Sub = identidadeDoIDToken(t.SegredoVal)
		a.registrarConta(t.Sub)
		return t.Sub != ""
	}
	if !a.o.troca || t.Segredo != "code" {
		return false
	}
	r := trocarCode(ctx, a.cli, a.lim, a.o, a.tokenURL, t.SegredoVal, t.RedirectURI, a.clientID, t.Verifier)
	t.TokenStatus = r.Status
	t.TokenErr = r.Erro
	t.AccessToken = r.AccessToken
	t.IDToken = r.IDToken
	t.Trocado = r.AccessToken != "" || r.IDToken != ""
	if !t.Trocado {
		return false
	}
	if a.o.userinfo {
		t.Sub = lerUserinfo(ctx, a.cli, a.lim, a.o, a.userURL, r.AccessToken)
	}
	if t.Sub == "" && r.IDToken != "" {
		t.Sub = identidadeDoIDToken(r.IDToken)
	}
	a.registrarConta(t.Sub)
	return true
}

func (a *app) registrarConta(sub string) {
	if sub == "" || a.conta != "" {
		return
	}
	a.conta = sub
	diagnostico("conta identificada pelo token obtido: %s", sub)
	diagnostico("  (se esta NÃO for a sua conta de teste, pare agora: %s só deve tocar a sua.)", toolName)
	emit("log", evt{"msg": "conta do token obtido: " + sub, "lvl": "warn"})
}

func (a *app) bateriaPKCE(ctx context.Context) {
	diga("")
	diga("PKCE (RFC 7636)")
	if a.tokenURL == "" || !a.o.troca {
		diga("  pulada: a bateria PKCE se decide no /token, e ela exige -troca com -token-url")
		diga("          (ou um token_endpoint no metadata). Nada foi testado aqui.")
		emit("log", evt{"msg": "bateria PKCE pulada: sem troca no /token", "lvl": "warn"})
		return
	}
	ver := verificadorPKCE()
	des := desafioS256(ver)
	extras := []par{{"code_challenge", des}, {"code_challenge_method", "S256"}}

	ctl := a.tentar(ctx, a.cli, "pkce/ctl", "pkce", "controle: verifier correto", a.legit, extras, nil)
	if ctl.Segredo != "code" {
		diga("  PARANDO a bateria: com code_challenge o fluxo não chegou a emitir code (estágio %s).", ctl.EstagioMax)
		a.emitirTentativa(ctl)
		return
	}
	rOK := trocarCode(ctx, a.cli, a.lim, a.o, a.tokenURL, ctl.SegredoVal, a.legit, a.clientID, ver)
	ctl.TokenStatus, ctl.Trocado, ctl.TokenErr = rOK.Status, rOK.AccessToken != "", rOK.Erro
	a.emitirTentativa(ctl)
	if !ctl.Trocado {
		diga("  PARANDO a bateria: a troca com o code_verifier CORRETO foi recusada (%d %s).",
			rOK.Status, rOK.Erro)
		diga("          Sem esse controle positivo, uma recusa não prova que o PKCE é verificado —")
		diga("          prova só que a troca não funciona nesta sessão. Nada foi testado aqui.")
		emit("log", evt{"msg": "bateria PKCE parada: controle positivo do /token falhou", "lvl": "warn"})
		return
	}
	diga("  controle : troca com o verifier correto → %d, access_token obtido    OK", rOK.Status)

	t1 := a.tentar(ctx, a.cli, "pkce/1", "pkce", "code_challenge no authorize, /token sem code_verifier", a.legit, extras, nil)
	if t1.Segredo == "code" {
		r := trocarCode(ctx, a.cli, a.lim, a.o, a.tokenURL, t1.SegredoVal, a.legit, a.clientID, "")
		t1.TokenStatus, t1.Trocado, t1.TokenErr = r.Status, r.AccessToken != "", r.Erro
		if t1.Trocado {
			a.relatar("pkce-downgrade", "high", "PKCE anunciado e não exigido na troca",
				"o authorize levou `code_challenge`/`S256` e o `POST /token` foi aceito SEM `code_verifier` "+
					"(HTTP "+itoa(r.Status)+"). Um atacante que capture o `code` o troca sem conhecer o verifier: "+
					"o PKCE não protege este cliente.", a.tokenURL, a.legit)
		} else {
			diga("  1 sem verifier          → recusado (%d %s)    PKCE exigido", r.Status, r.Erro)
		}
	} else {
		diga("  1 sem verifier          → o authorize não emitiu code (%s): nada trocado", t1.EstagioMax)
	}
	a.emitirTentativa(t1)

	t2 := a.tentar(ctx, a.cli, "pkce/2", "pkce", "code_verifier sorteado, diferente do desafio", a.legit, extras, nil)
	if t2.Segredo == "code" {
		r := trocarCode(ctx, a.cli, a.lim, a.o, a.tokenURL, t2.SegredoVal, a.legit, a.clientID, verificadorPKCE())
		t2.TokenStatus, t2.Trocado, t2.TokenErr = r.Status, r.AccessToken != "", r.Erro
		if t2.Trocado {
			a.relatar("pkce-nao-verificado", "crit", "PKCE aceito com code_verifier ERRADO",
				"a troca foi aceita (HTTP "+itoa(r.Status)+") com um `code_verifier` de 32 bytes sorteado "+
					"AGORA, que não tem relação nenhuma com o `code_challenge` enviado ao authorize. "+
					"O AS guarda o desafio e não o confere: o PKCE está presente e é decorativo.", a.tokenURL, a.legit)
		} else {
			diga("  2 verifier errado       → recusado (%d %s)    PKCE verificado", r.Status, r.Erro)
		}
	} else {
		diga("  2 verifier errado       → o authorize não emitiu code (%s): nada trocado", t2.EstagioMax)
	}
	a.emitirTentativa(t2)

	anunciaS256 := a.md != nil && contem(a.md.PKCE, "S256")
	if anunciaS256 {
		verP := verificadorPKCE()
		t3 := a.tentar(ctx, a.cli, "pkce/3", "pkce", "code_challenge_method=plain onde o metadata anuncia S256",
			a.legit, []par{{"code_challenge", verP}, {"code_challenge_method", "plain"}}, nil)
		if t3.Segredo == "code" {
			r := trocarCode(ctx, a.cli, a.lim, a.o, a.tokenURL, t3.SegredoVal, a.legit, a.clientID, verP)
			t3.TokenStatus, t3.Trocado, t3.TokenErr = r.Status, r.AccessToken != "", r.Erro
			if t3.Trocado {
				a.relatar("pkce-downgrade", "high", "PKCE rebaixado para `plain`",
					"o metadata anuncia `code_challenge_methods_supported: [S256]`, e mesmo assim o AS "+
						"aceitou `code_challenge_method=plain` e a troca com o verifier em texto claro "+
						"(HTTP "+itoa(r.Status)+"). Quem lê o `code_challenge` na URL lê o verifier.", a.tokenURL, a.legit)
			} else {
				diga("  3 plain × S256          → recusado (%d %s)    downgrade bloqueado", r.Status, r.Erro)
			}
		} else {
			diga("  3 plain × S256          → o authorize recusou `plain` (%s)    downgrade bloqueado",
				ou(t3.ErrCode, t3.EstagioMax))
		}
		a.emitirTentativa(t3)
	} else {
		diga("  3 plain × S256          → pulado: o metadata não anuncia code_challenge_methods_supported")
	}
}

func (a *app) bateriaEstado(ctx context.Context) {
	diga("")
	diga("state, nonce e ciclo de vida do code")

	t1 := a.tentar(ctx, a.cli, "state/1", "state", "authorize sem state", a.legit, nil, []string{"state"})
	if t1.EstagioMax == estEmissao {
		a.relatar("oauth-state-ausente", "med", "o AS emite sem `state`",
			"a authorize URL sem `state` chegou à emissão (`"+cortar(t1.Location, 120)+"`). O `state` é a "+
				"única defesa do RP contra login-CSRF (RFC 6749 §10.12): um AS que não o exige deixa a "+
				"escolha para cada cliente, e o cliente que esquecer aceita um `code` do atacante.", t1.URL, a.legit)
	} else {
		diga("  1 sem state             → %s (%s)    o AS exige state", t1.Veredito, t1.EstagioMax)
	}
	a.emitirTentativa(t1)

	if !a.o.troca || a.tokenURL == "" {
		diga("  2..4 (reuso de code, cross-client, vida útil) puladas: exigem -troca e token_endpoint.")
		return
	}

	base := a.tentar(ctx, a.cli, "state/ctl", "state", "controle: code legítimo trocado uma vez", a.legit, nil, nil)
	if base.Segredo != "code" {
		diga("  PARANDO: o fluxo legítimo não emitiu code agora (estágio %s) — sem code não há ciclo de vida a medir.",
			base.EstagioMax)
		a.emitirTentativa(base)
		return
	}
	r1 := trocarCode(ctx, a.cli, a.lim, a.o, a.tokenURL, base.SegredoVal, a.legit, a.clientID, "")
	base.TokenStatus, base.Trocado, base.TokenErr = r1.Status, r1.AccessToken != "", r1.Erro
	a.emitirTentativa(base)
	if !base.Trocado {
		diga("  PARANDO: a troca do code legítimo foi recusada (%d %s). Sem controle positivo, uma", r1.Status, r1.Erro)
		diga("          segunda recusa não diria nada sobre reuso. Nada foi testado aqui.")
		emit("log", evt{"msg": "bateria de estado parada: controle positivo do /token falhou", "lvl": "warn"})
		return
	}
	diga("  controle : primeira troca do code → %d, access_token obtido    OK", r1.Status)
	a.registrarConta(lerUserinfoSe(ctx, a, r1.AccessToken))

	r2 := trocarCode(ctx, a.cli, a.lim, a.o, a.tokenURL, base.SegredoVal, a.legit, a.clientID, "")
	if r2.AccessToken != "" {
		a.relatar("oauth-code-reutilizavel", "med", "o mesmo `code` foi trocado duas vezes",
			"o segundo `POST /token` com o MESMO `code` devolveu HTTP "+itoa(r2.Status)+" e outro "+
				"`access_token`. O RFC 6749 §4.1.2 manda o code ser de uso único e manda REVOGAR os tokens "+
				"emitidos quando ele é reapresentado — quem interceptar o code num log, num Referer ou num "+
				"histórico ainda pode usá-lo depois da vítima.", a.tokenURL, "code")
	} else {
		diga("  2 reuso do code         → recusado (%d %s)    uso único respeitado", r2.Status, r2.Erro)
	}
	emit("oauthtry", evt{"variante": "state/2", "familia": "state", "redirect_uri": a.legit,
		"nonce": base.Nonce, "veredito": mapVeredito(r2.AccessToken != ""), "estagio_max": estEmissao,
		"status": r2.Status, "segredo": "code", "trocado": r2.AccessToken != ""})

	if a.o.client2 != "" {
		t3 := a.tentar(ctx, a.cli, "state/3", "state", "code de um cliente trocado por outro client_id", a.legit, nil, nil)
		if t3.Segredo == "code" {
			r := trocarCode(ctx, a.cli, a.lim, a.o, a.tokenURL, t3.SegredoVal, a.legit, a.o.client2, "")
			t3.TokenStatus, t3.Trocado, t3.TokenErr = r.Status, r.AccessToken != "", r.Erro
			if t3.Trocado {
				a.relatar("oauth-code-cross-client", "crit", "`code` de um cliente aceito por outro",
					"o `code` emitido para `"+a.clientID+"` foi trocado com `client_id="+a.o.client2+
						"` e devolveu access_token (HTTP "+itoa(r.Status)+"). Qualquer cliente registrado no "+
						"mesmo AS — inclusive um que o atacante registre — resgata o code das contas dos outros.",
					a.tokenURL, a.o.client2)
			} else {
				diga("  3 code cross-client     → recusado (%d %s)    o code é ligado ao cliente", r.Status, r.Erro)
			}
		}
		a.emitirTentativa(t3)
	} else {
		diga("  3 code cross-client     → pulado: exige -client2 com um segundo client_id do MESMO AS")
	}

	if a.cli2 == nil {
		diga("  4 state cross-sessão    → pulado: exige -c2 com o jar de uma SEGUNDA conta SUA")
		return
	}
	t4 := a.tentar(ctx, a.cli, "state/4", "state", "callback da conta 1 apresentado com o jar da conta 2", a.legit, nil, nil)
	if t4.Segredo != "code" || t4.Location == "" {
		diga("  4 state cross-sessão    → pulado: a conta 1 não produziu callback com code agora")
		a.emitirTentativa(t4)
		return
	}
	c1 := seguirCadeia(ctx, a.cli, a.lim, a.o, pedido{metodo: "GET", url: t4.Location}, a.proprios)
	c2 := seguirCadeia(ctx, a.cli2, a.lim, a.o, pedido{metodo: "GET", url: t4.Location}, a.proprios)
	s1, s2 := ultimoStatus(c1), ultimoStatus(c2)
	ok1 := s1 >= 200 && s1 < 400
	if !ok1 {
		diga("  4 state cross-sessão    → pulado: o callback nem com a conta 1 foi aceito (%d) — sem controle positivo", s1)
	} else if s2 == s1 {
		a.relatar("oauth-state-nao-vinculado", "high", "o RP aceita um callback de outra sessão",
			"o `code`+`state` emitidos para a sessão de -c foram apresentados ao callback com o jar de -c2 e "+
				"o RP respondeu igual (HTTP "+itoa(s2)+", como a sessão original). O `state` não está "+
				"amarrado à sessão do navegador: é login-CSRF (CWE-352) — o atacante costura a conta dele "+
				"na sessão da vítima.", t4.Location, a.legit)
	} else {
		diga("  4 state cross-sessão    → conta 2 recebeu %d, conta 1 recebeu %d    o state é vinculado", s2, s1)
	}
	a.emitirTentativa(t4)
}

func lerUserinfoSe(ctx context.Context, a *app, token string) string {
	if !a.o.userinfo {
		return ""
	}
	return lerUserinfo(ctx, a.cli, a.lim, a.o, a.userURL, token)
}

func (a *app) bateriaRespType(ctx context.Context) {
	diga("")
	diga("troca de response_type (o segredo que cai no FRAGMENTO)")
	tipos := []string{"token", "id_token token", "code id_token", "code token"}
	for i, rt := range tipos {
		extras := []par{{"response_type", rt}}
		if strings.Contains(rt, "id_token") {
			extras = append(extras, par{"nonce", nonceHex() + nonceHex()})
			extras = append(extras, par{"response_mode", "fragment"})
		}
		t := a.tentar(ctx, a.cli, "resptype/"+itoa(i+1), "resptype", "response_type="+rt, a.legit, extras, nil)
		if t.EstagioMax == estEmissao && t.Segredo != "nenhum" {
			sev, tit := "low", "fluxo implícito habilitado (`response_type="+rt+"`)"
			det := "o AS emitiu `" + t.Segredo + "` em `" + t.Onde + "` para `response_type=" + rt + "`. " +
				"O implícito está desaconselhado desde o BCP de segurança de OAuth 2.0 (RFC 9700): o segredo " +
				"viaja no fragmento, sobrevive no histórico do navegador e vaza em qualquer open redirect do host."
			a.relatar("oauth-implicito-habilitado", sev, tit, det, t.URL, rt)
			a.implicitoMutado(ctx, rt, extras)
		} else {
			diga("  %-16s → %s (%s)", rt, t.Veredito, t.EstagioMax)
		}
		a.emitirTentativa(t)
	}
}

func (a *app) implicitoMutado(ctx context.Context, rt string, extras []par) {
	if len(a.aceitas) == 0 {
		return
	}
	m := a.aceitas[0]
	t := a.tentar(ctx, a.cli, "resptype/frag", "resptype", "response_type="+rt+" com o redirect_uri mutado aceito",
		m.RedirectURI, extras, nil)
	if t.Veredito == vAceito && (t.Segredo == "access_token" || t.Segredo == "id_token") {
		a.confirmar(ctx, &t)
		det := "o `Location` do AS foi `" + cortar(t.Location, 200) + "` — o `" + t.Segredo +
			"` está no FRAGMENTO, para um host que não é o alvo, e o `state` traz o nonce `" + t.Nonce +
			"` sorteado nesta execução. Não há troca no /token para recusar depois: quem controlar `" +
			t.Dest.Whatwg + "` recebe a sessão pronta."
		if t.Sub != "" {
			det += " O /userinfo com esse token devolveu " + t.Sub + "."
		}
		a.relatar("oauth-token-fragmento", ajustar("crit", t),
			"`"+t.Segredo+"` entregue no fragmento a destino mutado", det, t.URL, t.RedirectURI)
	}
	a.emitirTentativa(t)
}

func contem(l []string, v string) bool {
	for _, x := range l {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

func mapVeredito(ok bool) string {
	if ok {
		return vAceito
	}
	return vRejeitado
}
