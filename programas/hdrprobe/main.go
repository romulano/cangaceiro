// hdrprobe — auditoria passiva de cabeçalhos de resposta: clickjacking (sem
// X-Frame-Options e sem CSP frame-ancestors), HSTS, CSP, X-Content-Type-Options,
// Referrer-Policy e flags de cookie (Secure/HttpOnly/SameSite). Uma requisição,
// nenhum payload: só lê o que o alvo devolve.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	toolName     = "hdrprobe"
	agentePadrao = "hdrprobe"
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
	metodo   string
	headers  listaFlag
	cookie   string
	ua       string
	timeout  time.Duration
	insecure bool
	sensivel bool
}

func uso() {
	fmt.Fprint(os.Stderr, `hdrprobe — cabeçalhos de segurança da resposta (clickjacking e afins)

MÉTODO
  Uma requisição, leitura dos cabeçalhos. O achado de maior peso é clickjacking:
  página enquadrável (sem X-Frame-Options E sem CSP frame-ancestors). Com -sensivel
  a severidade do clickjacking sobe (página de login/ação). Os demais (HSTS, CSP,
  X-Content-Type-Options, Referrer-Policy, flags de cookie) saem como info/low.

USO
  hdrprobe -u https://alvo/login
  hdrprobe -u https://alvo/login -sensivel -json
  hdrprobe -u https://alvo/ -H "Cookie: s=..."

OPÇÕES
  -u         URL alvo
  -m         método (padrão GET)
  -sensivel  marca a URL como página sensível (eleva o clickjacking)
  -H         header extra, repetível
  -cookie    atalho para header Cookie
  -ua        User-Agent (padrão hdrprobe)
  -timeout   timeout (padrão 12s)
  -k         não valida certificado TLS
  -json      NDJSON em stdout (ver ../EVENTOS.md)
`)
}

func main() {
	var o opcoes
	flag.Usage = uso
	flag.StringVar(&o.url, "u", "", "URL alvo")
	flag.StringVar(&o.metodo, "m", "GET", "método HTTP")
	flag.BoolVar(&o.sensivel, "sensivel", false, "página sensível (eleva clickjacking)")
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
	inicio := time.Now()
	emit("begin", evt{"v": 1, "argv": os.Args[1:], "start": inicio.UTC().Format(time.RFC3339), "target": o.url})

	ctx, cancel := context.WithTimeout(context.Background(), o.timeout+2*time.Second)
	defer cancel()
	resp, err := buscar(ctx, &o)
	if err != nil {
		msg("erro: " + err.Error())
		emit("end", evt{"ok": false, "count": jsonCount(), "dur_ms": time.Since(inicio).Milliseconds(), "err": err.Error()})
		flushJSON()
		os.Exit(1)
	}
	h := resp.Header

	emit("http", evt{"url": o.url, "status": resp.StatusCode, "method": o.metodo, "ctype": h.Get("Content-Type")})
	if !jsonOut {
		fmt.Printf("%s  %d\n", o.url, resp.StatusCode)
	}

	avaliar(h, resp.StatusCode, &o)

	emit("end", evt{"ok": true, "count": jsonCount(), "dur_ms": time.Since(inicio).Milliseconds()})
	flushJSON()
}

func avaliar(h http.Header, status int, o *opcoes) {
	ctype := strings.ToLower(h.Get("Content-Type"))
	// clickjacking só se aplica a documento HTML enquadrável (não JSON, redirect, 204, imagem)
	ehDocumento := status >= 200 && status < 300 &&
		(strings.Contains(ctype, "text/html") || strings.Contains(ctype, "application/xhtml"))

	// --- Clickjacking: o achado principal ---
	xfo := strings.ToLower(strings.TrimSpace(h.Get("X-Frame-Options")))
	cspVals := h.Values("Content-Security-Policy")
	temFA := frameAncestorsAny(cspVals)
	switch {
	case !ehDocumento:
		msg(fmt.Sprintf("clickjacking não avaliado: resposta não é documento HTML 2xx (status %d, content-type %q)", status, h.Get("Content-Type")))
	case xfo == "" && !temFA:
		sev := "med"
		det := "Sem X-Frame-Options e sem CSP frame-ancestors: a página pode ser embutida em <iframe> por qualquer origem (clickjacking)."
		if o.sensivel {
			sev = "high"
			det = "Página marcada como sensível sem X-Frame-Options nem CSP frame-ancestors: enquadrável por qualquer origem — clickjacking sobre ação crítica."
		}
		finding("clickjacking", sev, "Clickjacking (página enquadrável)", det, o.url)
	case xfo == "allowall" || strings.HasPrefix(xfo, "allow-from"):
		finding("clickjacking", "low", "X-Frame-Options permissivo",
			fmt.Sprintf("X-Frame-Options=%q não protege de forma confiável (allowall/allow-from é legado e ignorado por navegadores modernos).", xfo), o.url)
	}

	// --- Demais cabeçalhos (contexto, severidade baixa) ---
	if len(cspVals) == 0 {
		info("no-csp", "Sem Content-Security-Policy", "Resposta sem CSP: nenhuma mitigação declarativa contra XSS/injeção de recurso.", o.url)
	}
	if h.Get("Strict-Transport-Security") == "" && strings.HasPrefix(strings.ToLower(o.url), "https://") {
		finding("no-hsts", "low", "Sem HSTS", "HTTPS sem Strict-Transport-Security: cliente pode ser rebaixado para HTTP (downgrade/SSL-strip).", o.url)
	}
	if !strings.EqualFold(h.Get("X-Content-Type-Options"), "nosniff") {
		info("no-nosniff", "Sem X-Content-Type-Options: nosniff", "Navegador pode adivinhar o Content-Type (MIME sniffing).", o.url)
	}
	if h.Get("Referrer-Policy") == "" {
		info("no-referrer-policy", "Sem Referrer-Policy", "Sem Referrer-Policy: a URL de origem pode vazar para terceiros.", o.url)
	}

	// --- Cookies ---
	for _, sc := range h.Values("Set-Cookie") {
		avaliarCookie(sc, o)
	}
}

func avaliarCookie(sc string, o *opcoes) {
	nome := sc
	if i := strings.IndexByte(sc, '='); i >= 0 {
		nome = sc[:i]
	}
	low := strings.ToLower(sc)
	sess := ehSessao(nome)
	sev := "info"
	if sess {
		sev = "low"
	}
	var faltas []string
	if !temFlag(sc, "httponly") {
		faltas = append(faltas, "HttpOnly")
	}
	if !temFlag(sc, "secure") {
		faltas = append(faltas, "Secure")
	}
	ss := sameSite(low)
	if ss == "" {
		faltas = append(faltas, "SameSite")
	} else if ss == "none" && !temFlag(sc, "secure") {
		faltas = append(faltas, "SameSite=None sem Secure (inválido)")
	}
	if len(faltas) > 0 {
		t := "Cookie sem atributos de segurança"
		if sess {
			t = "Cookie de sessão sem atributos de segurança"
		}
		finding("cookie-flags", sev, t,
			fmt.Sprintf("cookie %q sem: %s.", strings.TrimSpace(nome), strings.Join(faltas, ", ")), o.url)
	}
}

// frameAncestorsAny: cada header CSP é aplicado de forma independente pelo navegador,
// então basta UM deles ter frame-ancestors para bloquear o enquadramento.
func frameAncestorsAny(cspVals []string) bool {
	for _, csp := range cspVals {
		for _, dir := range strings.Split(csp, ";") {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(dir)), "frame-ancestors") {
				return true
			}
		}
	}
	return false
}

// temFlag confere atributo-bandeira (secure, httponly) como TOKEN do Set-Cookie,
// não por substring: um cookie chamado "__Secure-x" não mascara a falta de Secure.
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
	for _, p := range []string{"sess", "session", "sid", "auth", "token", "jwt", "jsessionid", "phpsessid", "asp.net", "connect.sid", "csrftoken"} {
		if strings.Contains(n, p) {
			return true
		}
	}
	return false
}

func buscar(ctx context.Context, o *opcoes) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, strings.ToUpper(o.metodo), o.url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", o.ua)
	if o.cookie != "" {
		req.Header.Set("Cookie", o.cookie)
	}
	for _, hh := range o.headers {
		if i := strings.IndexByte(hh, ':'); i > 0 {
			req.Header.Set(strings.TrimSpace(hh[:i]), strings.TrimSpace(hh[i+1:]))
		}
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: o.insecure}, Proxy: http.ProxyFromEnvironment}
	cli := &http.Client{Transport: tr, Timeout: o.timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
	return resp, nil
}

func finding(ftype, sev, title, detail, url string) {
	emit("finding", evt{"ftype": ftype, "sev": sev, "title": title, "detail": detail, "url": url})
	if !jsonOut {
		fmt.Printf("[%s] %s — %s\n", strings.ToUpper(sev), title, detail)
	}
}

func info(ftype, title, detail, url string) { finding(ftype, "info", title, detail, url) }

func msg(s string) {
	if jsonOut {
		emit("log", evt{"msg": s})
	} else {
		fmt.Fprintln(os.Stderr, s)
	}
}
