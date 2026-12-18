package main

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

type hop struct {
	N         int
	URL       string
	Metodo    string
	Status    int
	Location  string
	Dest      destino
	Estagio   string
	SetCookie bool
	Frag      string
	Len       int
	Ms        int
	Corpo     []byte
	Ctype     string
	RefPol    string
	Seguido   bool
	Erro      string
}

const (
	estLogin   = "login"
	estConsent = "consent"
	estValida  = "validacao"
	estEmissao = "emissao"
	estDesc    = "desconhecido"
)

var ordemEstagio = map[string]int{
	estDesc: 0, estLogin: 1, estConsent: 2, estValida: 3, estEmissao: 4,
}

var (
	reLogin    = regexp.MustCompile(`(?i)(^|/)(login|signin|sign-in|sso/session|auth/realms/[^/]+/(login|protocol/openid-connect/(login|auth)-actions))`)
	reFormAuth = regexp.MustCompile(`(?is)<form[^>]+action\s*=\s*["']?[^"'> ]*(authorize|consent|grant|oauth2?/auth)`)
	reCitaRURI = regexp.MustCompile(`(?i)redirect[_ ]?uri`)
)

var errosValidacao = map[string]bool{
	"invalid_request":           true,
	"invalid_redirect_uri":      true,
	"redirect_uri_mismatch":     true,
	"unauthorized_client":       true,
	"invalid_client":            true,
	"invalid_scope":             true,
	"unsupported_response_type": true,
	"access_denied":             true,
}

var errosInteracao = map[string]bool{
	"login_required":             true,
	"interaction_required":       true,
	"account_selection_required": true,
}

func classificarEstagio(status int, loc, ctype string, corpo []byte) (string, string) {
	errCode := errDaResposta(loc, ctype, corpo)
	switch {
	case errosInteracao[errCode]:
		return estLogin, errCode
	case errCode == "consent_required":
		return estConsent, errCode
	case errosValidacao[errCode]:
		return estValida, errCode
	}
	if loc != "" {
		q, f := partesURL(loc)
		for _, parte := range []string{q, f} {
			if temSegredoNaQuery(parte) {
				return estEmissao, errCode
			}
		}
	}
	if status == 401 {
		return estLogin, errCode
	}
	if loc != "" && reLogin.MatchString(loc) {
		return estLogin, errCode
	}
	texto := ""
	if strings.Contains(ctype, "html") || strings.Contains(ctype, "text") || ctype == "" {
		texto = string(corpo)
	}
	if texto != "" {
		if reFormAuth.MatchString(texto) {
			return estConsent, errCode
		}
		if status >= 400 && reCitaRURI.MatchString(texto) {
			return estValida, errCode
		}
		if status == 200 && reLogin.MatchString(texto) && strings.Contains(strings.ToLower(texto), "<form") {
			return estLogin, errCode
		}
	}
	return estDesc, errCode
}

func errDaResposta(loc, ctype string, corpo []byte) string {
	if loc != "" {
		q, f := partesURL(loc)
		for _, parte := range []string{q, f} {
			if v := pegarParam(parte, "error"); v != "" {
				return strings.ToLower(v)
			}
		}
	}
	if strings.Contains(ctype, "json") {
		if v := valorJSON(corpo, "error"); v != "" {
			return strings.ToLower(v)
		}
	}
	return ""
}

func partesURL(raw string) (query, frag string) {
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		frag = raw[i+1:]
		raw = raw[:i]
	}
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		query = raw[i+1:]
	}
	return query, frag
}

func temSegredoNaQuery(q string) bool {
	for _, k := range []string{"code", "access_token", "id_token"} {
		if v := pegarParam(q, k); v != "" {
			return true
		}
	}
	return false
}

func segredoDe(loc string) (tipo, valor, onde string) {
	q, f := partesURL(loc)
	for _, par := range []struct{ nome, parte, onde string }{
		{"access_token", f, "fragmento"}, {"id_token", f, "fragmento"},
		{"code", f, "fragmento"},
		{"access_token", q, "query"}, {"id_token", q, "query"}, {"code", q, "query"},
	} {
		if v := pegarParam(par.parte, par.nome); v != "" {
			return par.nome, v, par.onde
		}
	}
	return "nenhum", "", ""
}

func stateDe(loc string) string {
	q, f := partesURL(loc)
	if v := pegarParam(q, "state"); v != "" {
		return v
	}
	return pegarParam(f, "state")
}

type pedido struct {
	metodo  string
	url     string
	corpo   string
	ctype   string
	headers []string
}

func roundtrip(cli *http.Client, req *http.Request) (*http.Response, error) {
	if cli.Jar != nil {
		for _, c := range cli.Jar.Cookies(req.URL) {
			req.AddCookie(c)
		}
	}
	rt := cli.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if cli.Jar != nil {
		if cs := resp.Cookies(); len(cs) > 0 {
			cli.Jar.SetCookies(req.URL, cs)
		}
	}
	return resp, nil
}

func seguirCadeia(ctx context.Context, cli *http.Client, lim *limitador, o *opcoes,
	p pedido, proprios map[string]bool) []hop {
	var hops []hop
	atual := p
	for n := 1; n <= o.hops; n++ {
		if ctx.Err() != nil {
			break
		}
		if err := lim.esperar(ctx); err != nil {
			break
		}
		h := hop{N: n, URL: atual.url, Metodo: atual.metodo}
		var corpoR io.Reader
		if atual.corpo != "" {
			corpoR = strings.NewReader(atual.corpo)
		}
		rctx, cancelar := context.WithTimeout(ctx, o.timeout)
		req, err := http.NewRequestWithContext(rctx, atual.metodo, atual.url, corpoR)
		if err != nil {
			h.Erro = err.Error()
			hops = append(hops, h)
			cancelar()
			break
		}
		req.Header.Set("User-Agent", o.agente)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")
		if atual.ctype != "" {
			req.Header.Set("Content-Type", atual.ctype)
		}
		for _, hh := range append(append([]string{}, o.headers...), atual.headers...) {
			if k, v, ok := strings.Cut(hh, ":"); ok {
				req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
			}
		}
		t0 := time.Now()
		resp, err := roundtrip(cli, req)
		h.Ms = int(time.Since(t0).Milliseconds())
		if err != nil {
			h.Erro = err.Error()
			hops = append(hops, h)
			cancelar()
			break
		}
		lim.observar(resp)
		corpo, _ := io.ReadAll(io.LimitReader(resp.Body, o.maxCorpo))
		resp.Body.Close()
		cancelar()
		h.Status = resp.StatusCode
		h.Corpo = corpo
		h.Len = len(corpo)
		h.Ctype = resp.Header.Get("Content-Type")
		h.RefPol = resp.Header.Get("Referrer-Policy")
		h.SetCookie = len(resp.Header.Values("Set-Cookie")) > 0
		h.Location = resp.Header.Get("Location")
		if h.Location == "" {
			h.Location = redirecionamentoNoCorpo(corpo, h.Ctype)
		}
		baseHost := hostDe(atual.url)
		if h.Location != "" {
			h.Dest = analisarDestino(h.Location, baseHost)
			if i := strings.IndexByte(h.Location, '#'); i >= 0 {
				h.Frag = h.Location[i+1:]
			}
		}
		h.Estagio, _ = classificarEstagio(h.Status, h.Location, h.Ctype, corpo)
		if jsonOut && o.verbose {
			e := evt{"n": n, "url": atual.url, "method": atual.metodo, "status": h.Status,
				"estagio": h.Estagio, "len": h.Len, "ms": h.Ms, "set_cookie": h.SetCookie}
			if h.Location != "" {
				e["location"] = h.Location
				e["dest_host_go"] = h.Dest.Go
				e["dest_host_whatwg"] = h.Dest.Whatwg
			}
			if h.Frag != "" {
				e["frag"] = h.Frag
			}
			emit("hop", e)
		}
		if o.verbose && !jsonOut {
			diagnostico("  hop %d  %s %d  %s  Location: %s", n, atual.metodo, h.Status,
				h.Estagio, cortar(h.Location, 160))
		}

		prox, seguir := proximoSalto(h, atual.url, proprios)
		h.Seguido = seguir
		hops = append(hops, h)
		if !seguir {
			break
		}
		atual = pedido{metodo: "GET", url: prox}
	}
	return hops
}

func proximoSalto(h hop, base string, proprios map[string]bool) (string, bool) {
	if h.Status < 300 || h.Status >= 400 || h.Location == "" {
		return "", false
	}
	b, err := url.Parse(base)
	if err != nil {
		return "", false
	}
	ref, err := url.Parse(h.Location)
	if err != nil {
		return "", false
	}
	prox := b.ResolveReference(ref)
	if prox.Scheme != "http" && prox.Scheme != "https" {
		return "", false
	}
	if !proprios[strings.ToLower(prox.Host)] {
		return "", false
	}
	return prox.String(), true
}

var (
	reMeta = regexp.MustCompile(`(?is)<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]+content\s*=\s*["']?[^"'>]*url\s*=\s*([^"'>\s]+)`)
	reJS   = regexp.MustCompile(`(?is)(?:location\.href|location\.replace\(|window\.location\s*=|location\s*=)\s*["']([^"']+)["']`)
)

func redirecionamentoNoCorpo(corpo []byte, ctype string) string {
	if !strings.Contains(ctype, "html") && ctype != "" {
		return ""
	}
	if m := reMeta.FindSubmatch(corpo); m != nil {
		return strings.TrimSpace(string(m[1]))
	}
	return ""
}

func viaDoDesvio(h hop, corpo []byte) string {
	if h.Status >= 300 && h.Status < 400 {
		return "header"
	}
	if reMeta.Match(corpo) {
		return "meta"
	}
	if reJS.Match(corpo) {
		return "js"
	}
	return "header"
}

func hostDe(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Host)
}

func estagioMaximo(hops []hop) string {
	max := estDesc
	for _, h := range hops {
		if ordemEstagio[h.Estagio] > ordemEstagio[max] {
			max = h.Estagio
		}
	}
	return max
}

func hopDaEmissao(hops []hop) *hop {
	for i := range hops {
		if hops[i].Estagio == estEmissao {
			return &hops[i]
		}
	}
	return nil
}

func ultimoStatus(hops []hop) int {
	if len(hops) == 0 {
		return 0
	}
	return hops[len(hops)-1].Status
}

func cortar(s string, n int) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\n", "\\n"), "\r", "")
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
