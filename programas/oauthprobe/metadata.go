package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
)

type metadados struct {
	Issuer        string   `json:"issuer"`
	Authorization string   `json:"authorization_endpoint"`
	Token         string   `json:"token_endpoint"`
	Userinfo      string   `json:"userinfo_endpoint"`
	JWKS          string   `json:"jwks_uri"`
	RespTypes     []string `json:"response_types_supported"`
	RespModes     []string `json:"response_modes_supported"`
	Grants        []string `json:"grant_types_supported"`
	PKCE          []string `json:"code_challenge_methods_supported"`
	PAR           string   `json:"pushed_authorization_request_endpoint"`
	Registration  string   `json:"registration_endpoint"`
	Device        string   `json:"device_authorization_endpoint"`
	IDTokenAlgs   []string `json:"id_token_signing_alg_values_supported"`
	De            string   `json:"-"`
}

func (a *app) avaliarMetadados() {
	m := a.md
	if m == nil {
		return
	}
	for _, g := range m.Grants {
		if strings.EqualFold(g, "password") {
			a.relatar("oauth-ropc", "med", "grant `password` (ROPC) oferecido",
				"o metadata anuncia grant_type `password`: o Resource Owner Password Credentials entrega a senha "+
					"do usuário ao cliente e é DEPRECIADO pela RFC 9700.", m.De, a.o.url)
		}
		if strings.Contains(strings.ToLower(g), "device_code") {
			a.relatar("oauth-device-code", "info", "device authorization grant habilitado",
				"o metadata anuncia o device grant"+ou(" ("+m.Device+")", "")+": ele é phishável por código de "+
					"usuário (campanha Storm-2372, 2025) e burla MFA. Confira se o user_code é curto e se a tela de "+
					"consentimento nomeia o cliente.", m.De, a.o.url)
		}
	}
	if contem(m.PKCE, "plain") {
		a.relatar("oauth-pkce-plain-anunciado", "low", "PKCE `plain` oferecido no metadata",
			"code_challenge_methods_supported inclui `plain`: quem intercepta o `code_challenge` deriva o "+
				"`code_verifier`. A RFC 9700 exige S256.", m.De, a.o.url)
	}
	for _, alg := range m.IDTokenAlgs {
		switch strings.ToLower(alg) {
		case "none":
			a.relatar("oidc-idtoken-none", "high", "id_token com `alg: none` oferecido",
				"id_token_signing_alg_values_supported inclui `none`: um ID token sem assinatura é forjável.", m.De, a.o.url)
		case "hs256", "hs384", "hs512":
			a.relatar("oidc-idtoken-hmac", "med", "id_token HMAC (`"+alg+"`) oferecido",
				"o id_token pode ser assinado com HMAC ("+alg+"): abre confusão de algoritmo RS256→HS256 quando "+
					"a chave pública é conhecida (jwks_uri). Cruze com o jwtprobe.", m.De, a.o.url)
		}
	}
	if m.Registration != "" {
		a.relatar("oauth-dcr", "info", "registro dinâmico de cliente publicado",
			"registration_endpoint="+m.Registration+": se aceitar registro sem autenticação, os URIs que ele busca "+
				"(logo_uri, jwks_uri, request_uri, sector_identifier_uri) viram superfície de SSRF, e dá para "+
				"registrar um redirect_uri próprio, alargando a allowlist.", m.De, a.o.url)
	}
}

func caminhosDescoberta(authURL string) []string {
	u, err := url.Parse(authURL)
	if err != nil {
		return nil
	}
	origem := u.Scheme + "://" + u.Host
	var base []string
	p := strings.TrimSuffix(u.Path, "/")
	for p != "" && p != "/" {
		i := strings.LastIndexByte(p, '/')
		if i < 0 {
			break
		}
		p = p[:i]
		if p != "" {
			base = append(base, p)
		}
		if len(base) >= 3 {
			break
		}
	}
	out := []string{
		origem + "/.well-known/openid-configuration",
		origem + "/.well-known/oauth-authorization-server",
	}
	for _, b := range base {
		out = append(out, origem+b+"/.well-known/openid-configuration")
		out = append(out, origem+"/.well-known/oauth-authorization-server"+b)
	}
	if len(out) > 6 {
		out = out[:6]
	}
	return out
}

func descobrir(ctx context.Context, cli *http.Client, lim *limitador, o *opcoes, authURL string) *metadados {
	for _, c := range caminhosDescoberta(authURL) {
		if ctx.Err() != nil {
			return nil
		}
		if err := lim.esperar(ctx); err != nil {
			return nil
		}
		req, err := http.NewRequestWithContext(ctx, "GET", c, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", o.agente)
		req.Header.Set("Accept", "application/json")
		resp, err := cli.Do(req)
		if err != nil {
			continue
		}
		lim.observar(resp)
		corpo, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Type"), "json") {
			continue
		}
		var m metadados
		if json.Unmarshal(corpo, &m) != nil {
			continue
		}
		if m.Authorization == "" && m.Token == "" {
			continue
		}
		m.De = c
		return &m
	}
	return nil
}

func valorJSON(b []byte, chave string) string {
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return ""
	}
	v, ok := m[chave]
	if !ok {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strings.TrimSuffix(strings.TrimRight(strconvFloat(t), "0"), ".")
	case bool:
		if t {
			return "true"
		}
		return "false"
	}
	return ""
}

func strconvFloat(f float64) string {
	b, _ := json.Marshal(f)
	return string(b)
}

func identidade(b []byte) string {
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return ""
	}
	var partes []string
	for _, k := range []string{"sub", "email", "preferred_username", "username", "name", "login", "id"} {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && s != "" {
				partes = append(partes, k+"="+s)
			}
		}
	}
	if len(partes) > 3 {
		partes = partes[:3]
	}
	return strings.Join(partes, " ")
}
