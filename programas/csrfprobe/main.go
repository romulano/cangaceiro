// csrfprobe — proteção contra CSRF. Passivo por padrão: busca a página, acha o
// formulário e diz se falta token anti-CSRF e se o cookie de sessão tem SameSite.
// Com -prove (opt-in, intrusivo, exige -cookie) reenvia a ação SEM o token para
// provar que o servidor não valida — isso executa a ação de estado.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	toolName     = "csrfprobe"
	agentePadrao = "csrfprobe"
)

type listaFlag []string

func (l *listaFlag) String() string { return strings.Join(*l, ", ") }
func (l *listaFlag) Set(v string) error {
	if v = strings.TrimSpace(v); v != "" {
		*l = append(*l, v)
	}
	return nil
}

type opcoes struct {
	url      string
	headers  listaFlag
	cookie   string
	ua       string
	timeout  time.Duration
	insecure bool
	prove    bool
}

func uso() {
	fmt.Fprint(os.Stderr, `csrfprobe — proteção contra CSRF (passivo por padrão)

MÉTODO
  Busca -u, localiza o <form> (prefere POST), e verifica:
   - falta de campo de token anti-CSRF (csrf/xsrf/authenticity_token/_token/nonce);
   - cookie de sessão sem SameSite, ou SameSite=None sem Secure.
  Com -prove (exige -cookie de uma sessão válida) reenvia a ação do form SEM o
  token e, se for aceita, emite o achado alto "token não validado". -prove é
  INTRUSIVO: dispara a ação de estado. Use só com autorização.

USO
  csrfprobe -u https://alvo/conta/perfil
  csrfprobe -u https://alvo/conta/email -cookie "session=..." -prove -json

OPÇÕES
  -u         URL da página com o formulário
  -prove     testa ativamente o reenvio sem token (intrusivo; exige -cookie)
  -H         header extra, repetível
  -cookie    atalho para header Cookie (sessão)
  -ua        User-Agent (padrão csrfprobe)
  -timeout   timeout por requisição (padrão 12s)
  -k         não valida certificado TLS
  -json      NDJSON em stdout (ver ../EVENTOS.md)
`)
}

func main() {
	var o opcoes
	flag.Usage = uso
	flag.StringVar(&o.url, "u", "", "URL da página com o formulário")
	flag.BoolVar(&o.prove, "prove", false, "teste ativo (intrusivo)")
	flag.Var(&o.headers, "H", "header extra (repetível)")
	flag.StringVar(&o.cookie, "cookie", "", "atalho para header Cookie")
	flag.StringVar(&o.ua, "ua", agentePadrao, "User-Agent")
	flag.DurationVar(&o.timeout, "timeout", 12*time.Second, "timeout por requisição")
	flag.BoolVar(&o.insecure, "k", false, "não validar certificado TLS")
	jsonFlag := flag.Bool("json", false, "saída NDJSON")
	flag.Parse()
	setupJSON(*jsonFlag)

	if strings.TrimSpace(o.url) == "" {
		uso()
		os.Exit(2)
	}
	base, err := url.Parse(o.url)
	if err != nil || base.Host == "" {
		fmt.Fprintf(os.Stderr, "URL inválida: %v\n", err)
		os.Exit(2)
	}

	inicio := time.Now()
	emit("begin", evt{"v": 1, "argv": os.Args[1:], "start": inicio.UTC().Format(time.RFC3339), "target": o.url})

	cli := novoCliente(&o)
	status, body, hdr, err := get(cli, o.url, &o)
	if err != nil {
		msg("erro: " + err.Error())
		emit("end", evt{"ok": false, "count": jsonCount(), "dur_ms": time.Since(inicio).Milliseconds(), "err": err.Error()})
		flushJSON()
		os.Exit(1)
	}
	emit("http", evt{"url": o.url, "status": status, "method": "GET", "ctype": hdr.Get("Content-Type")})

	achou := false

	// --- Cookies de sessão: SameSite ---
	for _, sc := range hdr.Values("Set-Cookie") {
		if f := avaliarCookie(sc, o.url); f {
			achou = true
		}
	}

	// --- Formulários: avalia TODOS os forms POST, não só o primeiro ---
	forms := extraiForms(string(body))
	var postForms []*form
	for i := range forms {
		if strings.EqualFold(forms[i].metodo, "POST") {
			postForms = append(postForms, &forms[i])
		}
	}
	switch {
	case len(forms) == 0:
		msg("nenhum formulário na página")
	case len(postForms) == 0:
		msg("nenhum formulário POST na página (só GET)")
	}
	for _, f := range postForms {
		if f.tokenNome != "" {
			msg(fmt.Sprintf("form %q tem token anti-CSRF: campo %q", f.action, f.tokenNome))
			continue
		}
		emit("finding", evt{
			"ftype": "csrf-token-ausente", "sev": "med", "title": "Formulário POST sem token anti-CSRF",
			"url": o.url,
			"detail": fmt.Sprintf("form action=%q method=POST sem campo de token anti-CSRF: forjável de outra origem SE o cookie de sessão não tiver SameSite=Lax/Strict. Confirme o SameSite do cookie e use -prove p/ provar.", f.action),
		})
		if !jsonOut {
			fmt.Printf("[MED] form POST %q sem token anti-CSRF\n", f.action)
		}
		achou = true
		if o.prove {
			if o.cookie == "" {
				msg("-prove exige -cookie (sessão válida); pulando teste ativo")
			} else if provarSemValidacao(cli, base, f, &o) {
				achou = true
			}
		}
	}

	emit("end", evt{"ok": true, "count": jsonCount(), "dur_ms": time.Since(inicio).Milliseconds()})
	flushJSON()
	if !achou {
		os.Exit(1)
	}
}

func avaliarCookie(sc, u string) bool {
	nome := sc
	if i := strings.IndexByte(sc, '='); i >= 0 {
		nome = sc[:i]
	}
	if !ehSessao(nome) {
		return false
	}
	low := strings.ToLower(sc)
	ss := sameSite(low)
	if ss == "" {
		emit("finding", evt{"ftype": "csrf-cookie-samesite", "sev": "low", "title": "Cookie de sessão sem SameSite",
			"url": u, "detail": fmt.Sprintf("cookie de sessão %q sem SameSite: navegador pode enviá-lo em requisição cross-site (vetor de CSRF).", strings.TrimSpace(nome))})
		if !jsonOut {
			fmt.Printf("[LOW] cookie de sessão %q sem SameSite\n", strings.TrimSpace(nome))
		}
		return true
	}
	if ss == "none" && !temFlag(sc, "secure") {
		emit("finding", evt{"ftype": "csrf-cookie-samesite", "sev": "med", "title": "Cookie SameSite=None sem Secure",
			"url": u, "detail": fmt.Sprintf("cookie de sessão %q com SameSite=None sem Secure: enviado cross-site e inseguro.", strings.TrimSpace(nome))})
		if !jsonOut {
			fmt.Printf("[MED] cookie %q SameSite=None sem Secure\n", strings.TrimSpace(nome))
		}
		return true
	}
	return false
}

func provarSemValidacao(cli *http.Client, base *url.URL, f *form, o *opcoes) bool {
	actionURL := resolver(base, f.action)
	// monta o corpo com todos os campos MENOS o token anti-CSRF
	vals := url.Values{}
	for nome, v := range f.campos {
		if nome == f.tokenNome {
			continue
		}
		vals.Set(nome, v)
	}
	status, body, hdr, err := postForm(cli, actionURL, vals, o)
	if err != nil {
		msg("teste ativo falhou: " + err.Error())
		return false
	}
	emit("http", evt{"url": actionURL, "status": status, "method": "POST"})
	aceito, nota := aceitouSemToken(status, hdr.Get("Location"), string(body))
	if aceito {
		emit("finding", evt{
			"ftype": "csrf-sem-validacao", "sev": "high", "title": "Ação de estado aceita sem token anti-CSRF",
			"url": actionURL,
			"detail": fmt.Sprintf("reenvio de %q sem o token foi aceito (status %d%s) usando apenas o cookie de sessão — o servidor não valida CSRF.", actionURL, status, nota),
		})
		if !jsonOut {
			fmt.Printf("[HIGH] ação aceita sem token anti-CSRF: %s (status %d)\n", actionURL, status)
		}
		return true
	}
	msg(fmt.Sprintf("reenvio sem token foi rejeitado/bloqueado (status %d) — proteção aparenta ativa", status))
	return false
}

// aceitouSemToken decide se o reenvio SEM token foi aceito, evitando os dois erros
// clássicos: (1) contar 3xx de rejeição (redirect p/ login/erro) como sucesso; e
// (2) marcar como bloqueio qualquer página que só contenha a substring "csrf"
// (ex.: <meta name=csrf-token>, onipresente). Exige marcador específico de bloqueio.
func aceitouSemToken(status int, location, corpo string) (bool, string) {
	bl := strings.ToLower(corpo)
	for _, m := range []string{"invalid csrf", "csrf token", "csrf verification", "csrf failed",
		"token mismatch", "invalid token", "verification failed", "access denied", "csrf attack"} {
		if strings.Contains(bl, m) {
			return false, ""
		}
	}
	switch {
	case status == 400 || status == 401 || status == 403 || status == 419:
		return false, ""
	case status >= 200 && status < 300:
		return true, ""
	case status >= 300 && status < 400:
		loc := strings.ToLower(location)
		for _, m := range []string{"login", "signin", "sign-in", "entrar", "/auth", "error", "erro", "denied", "forbidden", "unauthor"} {
			if strings.Contains(loc, m) {
				return false, "" // redirect de rejeição
			}
		}
		return true, fmt.Sprintf(" (3xx -> %q; padrão PRG de sucesso)", location)
	default:
		return false, ""
	}
}

func resolver(base *url.URL, action string) string {
	if strings.TrimSpace(action) == "" {
		return base.String()
	}
	ref, err := url.Parse(action)
	if err != nil {
		return action
	}
	return base.ResolveReference(ref).String()
}

func get(cli *http.Client, u string, o *opcoes) (int, []byte, http.Header, error) {
	ctx, cancel := context.WithTimeout(context.Background(), o.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, nil, nil, err
	}
	aplica(req, o)
	resp, err := cli.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return resp.StatusCode, b, resp.Header, nil
}

func postForm(cli *http.Client, u string, vals url.Values, o *opcoes) (int, []byte, http.Header, error) {
	ctx, cancel := context.WithTimeout(context.Background(), o.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(vals.Encode()))
	if err != nil {
		return 0, nil, nil, err
	}
	aplica(req, o)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := cli.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return resp.StatusCode, b, resp.Header, nil
}

func aplica(req *http.Request, o *opcoes) {
	req.Header.Set("User-Agent", o.ua)
	if o.cookie != "" {
		req.Header.Set("Cookie", o.cookie)
	}
	for _, h := range o.headers {
		if i := strings.IndexByte(h, ':'); i > 0 {
			req.Header.Set(strings.TrimSpace(h[:i]), strings.TrimSpace(h[i+1:]))
		}
	}
}

func novoCliente(o *opcoes) *http.Client {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: o.insecure}, Proxy: http.ProxyFromEnvironment}
	return &http.Client{Transport: tr, Timeout: o.timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// temFlag confere um atributo-bandeira (secure, httponly) como TOKEN do Set-Cookie,
// não por substring: um cookie chamado "secure_x" não deve mascarar a falta de Secure.
func temFlag(cookie, flag string) bool {
	flag = strings.ToLower(flag)
	for _, part := range strings.Split(cookie, ";") {
		if strings.ToLower(strings.TrimSpace(part)) == flag {
			return true
		}
	}
	return false
}

func sameSite(lowCookie string) string {
	for _, part := range strings.Split(lowCookie, ";") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "samesite=") {
			return strings.TrimPrefix(part, "samesite=")
		}
	}
	return ""
}

func ehSessao(nome string) bool {
	n := strings.ToLower(strings.TrimSpace(nome))
	for _, p := range []string{"sess", "session", "sid", "auth", "token", "jwt", "jsessionid", "phpsessid", "asp.net", "connect.sid"} {
		if strings.Contains(n, p) {
			return true
		}
	}
	return false
}

func msg(s string) {
	if jsonOut {
		emit("log", evt{"msg": s})
	} else {
		fmt.Fprintln(os.Stderr, s)
	}
}
