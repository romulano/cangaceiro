// openredir — redirecionamento aberto: injeta um host-canário num parâmetro de
// redirect e confirma no cabeçalho Location (não no corpo) que o alvo manda o
// navegador para fora. Sem heurística frágil: só vira achado quando o HOST do
// Location é o canário.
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
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const (
	toolName     = "openredir"
	agentePadrao = "openredir"
)

// houveResposta vira true quando ao menos uma requisição obteve resposta do alvo;
// permite distinguir "varreu e nada" de "alvo inalcançável" no evento end.
var houveResposta bool

type listaFlag []string

func (l *listaFlag) String() string { return strings.Join(*l, ", ") }
func (l *listaFlag) Set(v string) error {
	if v = strings.TrimSpace(v); v != "" {
		*l = append(*l, v)
	}
	return nil
}

type opcoes struct {
	url       string
	param     string
	canary    string
	headers   listaFlag
	cookie    string
	ua        string
	timeout   time.Duration
	insecure  bool
	comuns    bool
	corpoTamb bool
}

// nomes comuns de parâmetro de redirecionamento
var paramsComuns = []string{
	"next", "url", "redirect", "redirect_uri", "redirect_url", "return", "returnUrl",
	"return_url", "returnTo", "return_to", "dest", "destination", "continue", "r", "u",
	"to", "out", "view", "image_url", "go", "goto", "target", "link", "forward",
	"callback", "redir", "redirect_to", "checkout_url", "ReturnUrl",
}

func uso() {
	fmt.Fprint(os.Stderr, `openredir — redirecionamento aberto (prova pelo cabeçalho Location)

MÉTODO
  Para cada parâmetro candidato injeta variações de uma URL cujo HOST é um
  canário (ex. canary.openredir.test) — forma absoluta, scheme-relative //,
  barra invertida, scheme sem barra, etc. — e NÃO segue o redirect. Só há
  achado quando o host efetivo do Location é o canário; reflexão só no corpo
  (meta-refresh / location.href) sai como achado de MENOR severidade e opt-in.

USO
  openredir -u "https://alvo/login?next=/painel"
  openredir -u "https://alvo/go?u=x" -p u
  openredir -u "https://alvo/r?a=1&b=2" -comuns
  openredir -u https://alvo/login?next=/x -H "Cookie: s=..." -json

OPÇÕES
  -u        URL alvo (pode já conter o parâmetro)
  -p        parâmetro a testar (padrão: os presentes na query)
  -comuns   também testa uma lista de nomes comuns de redirect
  -canary   host-canário (padrão canary.openredir.test)
  -corpo    também inspeciona o corpo (meta-refresh / location); menor severidade
  -H        header extra, repetível (ex. -H "Cookie: s=...")
  -cookie   atalho para -H "Cookie: ..."
  -ua       User-Agent (padrão openredir)
  -timeout  timeout por requisição (padrão 12s)
  -k        não valida certificado TLS
  -json     NDJSON em stdout (ver ../EVENTOS.md)
`)
}

func main() {
	var o opcoes
	flag.Usage = uso
	flag.StringVar(&o.url, "u", "", "URL alvo")
	flag.StringVar(&o.param, "p", "", "parâmetro a testar")
	flag.BoolVar(&o.comuns, "comuns", false, "também testa nomes comuns de redirect")
	flag.StringVar(&o.canary, "canary", "canary.openredir.test", "host-canário")
	flag.BoolVar(&o.corpoTamb, "corpo", false, "também inspeciona o corpo")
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
	o.canary = strings.ToLower(strings.TrimSpace(o.canary))

	inicio := time.Now()
	emit("begin", evt{"v": 1, "argv": os.Args[1:], "start": inicio.UTC().Format(time.RFC3339), "target": o.url})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	alvos := paramsAlvo(base, &o)
	if len(alvos) == 0 {
		msg("nenhum parâmetro candidato; informe -p")
		emit("end", evt{"ok": false, "count": jsonCount(), "dur_ms": time.Since(inicio).Milliseconds(), "err": "sem parâmetro candidato"})
		flushJSON()
		os.Exit(1)
	}
	msg(fmt.Sprintf("testando %d parâmetro(s) contra canário %q", len(alvos), o.canary))

	cli := novoCliente(&o)
	achou := false
	for _, p := range alvos {
		if ctx.Err() != nil {
			break
		}
		if testaParam(ctx, cli, base, p, &o) {
			achou = true
		}
	}

	okFim := houveResposta
	fim := evt{"ok": okFim, "count": jsonCount(), "dur_ms": time.Since(inicio).Milliseconds()}
	if !okFim {
		fim["err"] = "nenhuma resposta do alvo (inalcançável?)"
	}
	emit("end", fim)
	flushJSON()
	if !achou {
		os.Exit(1)
	}
}

func paramsAlvo(base *url.URL, o *opcoes) []string {
	q := base.Query()
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if o.param != "" {
		add(o.param)
		return out
	}
	for k := range q {
		add(k)
	}
	// padrão: só os parâmetros presentes. Sem nenhum presente, ou com -comuns,
	// acrescenta a lista de nomes comuns.
	if len(out) == 0 || o.comuns {
		for _, p := range paramsComuns {
			add(p)
		}
	}
	return out
}

// payloads cujo HOST efetivo deve ser o canário
func payloads(canary string) []string {
	return []string{
		"https://" + canary + "/",
		"http://" + canary + "/",
		"//" + canary + "/",
		"https:/" + canary + "/",
		"https:\\\\" + canary + "\\",
		"/\\" + canary + "/",
		"/%09/" + canary,
		"https://" + canary + "%2f%2e%2e",
		"%2f%2f" + canary + "%2f",
		"\\/\\/" + canary + "/",
		"https://" + canary + "@" + canary + "/",
	}
}

func testaParam(ctx context.Context, cli *http.Client, base *url.URL, param string, o *opcoes) bool {
	for _, pay := range payloads(o.canary) {
		if ctx.Err() != nil {
			return false
		}
		u := *base
		q := u.Query()
		q.Set(param, pay)
		u.RawQuery = q.Encode()
		// alguns payloads (encoded) perdem sentido após Encode; manda também a forma crua
		formas := []string{u.String()}
		if cru := cruComParam(base, param, pay); cru != "" && cru != u.String() {
			formas = append(formas, cru)
		}
		for _, alvo := range formas {
			loc, status, ok := enviar(ctx, cli, alvo, o)
			if !ok {
				continue
			}
			if loc != "" {
				emit("http", evt{"url": alvo, "status": status, "method": "GET", "redirect": loc})
				if h, via := hostEfetivo(loc, base); via != "" && hostBate(h, o.canary) {
					emit("finding", evt{
						"ftype": "open-redirect", "sev": "high", "title": "Redirecionamento aberto",
						"url": alvo,
						"detail": fmt.Sprintf("parâmetro %q aceitou %q; Location aponta para host externo %q (%s). Status %d.",
							param, pay, h, via, status),
						"alvo": param, "valor": pay,
					})
					if !jsonOut {
						fmt.Printf("[OPEN-REDIRECT] %s  param=%s  -> %s  (host=%s, %s)\n", alvo, param, loc, h, via)
					}
					return true
				}
			} else if o.corpoTamb {
				if hit := corpoAponta(ctx, cli, alvo, o); hit != "" {
					emit("finding", evt{
						"ftype": "open-redirect-body", "sev": "low", "title": "Redirecionamento aberto via corpo",
						"url":    alvo,
						"detail": fmt.Sprintf("parâmetro %q refletido em redirect no corpo (%s); sem 3xx. Confirmar manualmente.", param, hit),
						"alvo":   param, "valor": pay,
					})
					if !jsonOut {
						fmt.Printf("[redirect-corpo] %s param=%s (%s)\n", alvo, param, hit)
					}
					return true
				}
			}
		}
	}
	return false
}

func cruComParam(base *url.URL, param, val string) string {
	u := *base
	pairs := []string{}
	for k, vs := range base.Query() {
		if k == param {
			continue
		}
		for _, v := range vs {
			pairs = append(pairs, url.QueryEscape(k)+"="+url.QueryEscape(v))
		}
	}
	pairs = append(pairs, url.QueryEscape(param)+"="+val) // val cru, sem re-encode
	u.RawQuery = strings.Join(pairs, "&")
	return u.String()
}

func enviar(ctx context.Context, cli *http.Client, alvo string, o *opcoes) (loc string, status int, ok bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, alvo, nil)
	if err != nil {
		return "", 0, false
	}
	aplicaHeaders(req, o)
	resp, err := cli.Do(req)
	if err != nil {
		msg("erro: " + err.Error())
		return "", 0, false
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	houveResposta = true
	return resp.Header.Get("Location"), resp.StatusCode, true
}

func corpoAponta(ctx context.Context, cli *http.Client, alvo string, o *opcoes) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, alvo, nil)
	if err != nil {
		return ""
	}
	aplicaHeaders(req, o)
	resp, err := cli.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	body := strings.ToLower(string(b))
	c := o.canary
	if strings.Contains(body, "url="+c) || strings.Contains(body, "url=http") && strings.Contains(body, c) {
		if strings.Contains(body, "meta") && strings.Contains(body, "refresh") {
			return "meta-refresh"
		}
	}
	if (strings.Contains(body, "location.href") || strings.Contains(body, "location.replace") || strings.Contains(body, "window.location")) && strings.Contains(body, c) {
		return "javascript"
	}
	return ""
}

func aplicaHeaders(req *http.Request, o *opcoes) {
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
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: o.insecure},
		Proxy:           http.ProxyFromEnvironment,
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       o.timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func msg(s string) {
	if jsonOut {
		emit("log", evt{"msg": s})
	} else {
		fmt.Fprintln(os.Stderr, s)
	}
}
