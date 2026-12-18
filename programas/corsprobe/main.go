package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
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
	toolName     = "corsprobe"
	agentePadrao = "corsprobe"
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
	ua       string
	rate     float64
	timeout  time.Duration
	maxCorpo int64
	insecure bool
}

type resposta struct {
	status       int
	acao         string
	acaoPresente bool
	acac         bool
	vary         string
	tam          int
	soma         string
	ms           int
	erro         string
}

type teste struct {
	id     string
	origem string
	rotulo string
}

type achado struct {
	ftype  string
	sev    string
	titulo string
	origem string
	detail string
}

func uso() {
	fmt.Fprint(os.Stderr, `corsprobe — má configuração de CORS (leitura cross-origin de resposta autenticada)

Não há payload aqui. O método é: uma requisição de CONTROLE (sem Origin), uma
origem-isca ALEATÓRIA, e a comparação literal do que voltou em
Access-Control-Allow-Origin. A severidade sai de duas perguntas: a origem-isca
foi refletida, e veio Access-Control-Allow-Credentials: true?

USO
  # básico: descobre se o endpoint reflete origem arbitraria
  corsprobe -u https://api.alvo.com/conta

  # com credenciais (o caso que importa): mande seu proprio cookie/token para
  # provar que a RESPOSTA autenticada fica legivel para outra origem
  corsprobe -u https://api.alvo.com/conta \
            -H "Cookie: session=SEU_COOKIE_DE_TESTE"

OPÇÕES
  -u        URL do endpoint (obrigatorio)
  -m        método (padrão GET)
  -H        header extra, repetível (ex.: -H "Cookie: ..." -H "Authorization: ...")
  -ua       User-Agent (padrão corsprobe)
  -timeout  por requisição (padrão 12s)
  -rate     teto de requisições por segundo (0 = sem teto; o volume é fixo e
            pequeno, ~8 requisições, mas 429/503 do alvo sempre freiam)
  -k        não validar certificado TLS (alvo com cert self-signed)
  -json     NDJSON em stdout (ver ../EVENTOS.md)

O QUE SAI
  cors-origem-refletida      reflete uma origem arbitraria (qualquer site le a
                             resposta). high com credenciais, low sem.
  cors-null-confiavel        reflete Origin: null (iframe sandbox, data:, redirect
                             cross-site geram null). high com credenciais.
  cors-bypass-parser         o servidor TENTA validar mas a checagem e burlavel
                             (startsWith, endsWith, ponto nao escapado no regex,
                             downgrade para http). high com credenciais.
  cors-subdominio-confiavel  reflete qualquer subdominio do dominio registravel —
                             pivo: exige um subdominio controlavel (XSS/takeover).
                             med com credenciais.
  cors-curinga               Access-Control-Allow-Origin: * — dado publico legivel
                             cross-origin. info (o navegador recusa * com credencial).

Sem reflexão e sem curinga, imprime o ACAO que o servidor manda sozinho e encerra.
`)
}

func main() {
	var o opcoes
	flag.Usage = uso
	flag.StringVar(&o.url, "u", "", "URL do endpoint")
	flag.StringVar(&o.metodo, "m", "GET", "método HTTP")
	flag.Var(&o.headers, "H", "header extra (repetível)")
	flag.StringVar(&o.ua, "ua", agentePadrao, "User-Agent")
	flag.Float64Var(&o.rate, "rate", 0, "teto de requisições por segundo (0 = sem teto)")
	flag.DurationVar(&o.timeout, "timeout", 12*time.Second, "timeout por requisição")
	flag.BoolVar(&o.insecure, "k", false, "não validar certificado TLS")
	flag.Int64Var(&o.maxCorpo, "maxbody", 1<<20, "limite de leitura do corpo (bytes)")
	jsonFlag := flag.Bool("json", false, "saída NDJSON")
	flag.Parse()

	setupJSON(*jsonFlag)
	inicio := time.Now()

	if o.url == "" {
		fmt.Fprintln(os.Stderr, "corsprobe: -u é obrigatório (use -h)")
		os.Exit(2)
	}
	u, err := url.Parse(o.url)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		fmt.Fprintf(os.Stderr, "corsprobe: URL inválida: %q\n", o.url)
		os.Exit(2)
	}
	o.metodo = strings.ToUpper(strings.TrimSpace(o.metodo))

	emit("begin", evt{"v": 1, "argv": os.Args[1:], "start": inicio.UTC().Format(time.RFC3339)})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cli := &http.Client{
		Timeout: o.timeout,
		Transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: o.insecure},
			DisableKeepAlives:   os.Getenv("REVEZADOR_POR_REQUEST") == "1",
			MaxIdleConns:        4,
			IdleConnTimeout:     30 * time.Second,
			TLSHandshakeTimeout: o.timeout,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	lim := novoLimitador(o.rate)

	rodar(ctx, o, u, cli, lim, inicio)
}

type linhaMatriz struct {
	t    teste
	r    resposta
	refl bool
}

func avaliar(ctx context.Context, o opcoes, u *url.URL, cli *http.Client, lim *limitador) (achados []achado, matriz []linhaMatriz, err error) {
	base, err := buscar(ctx, o, u, cli, lim, "")
	if err != nil {
		return nil, nil, fmt.Errorf("a requisição de controle falhou: %w", err)
	}
	matriz = append(matriz, linhaMatriz{teste{id: "base", rotulo: "(controle, sem Origin)"}, base, false})

	testes := montarTestes(u)
	respo := map[string]resposta{}
	refletido := map[string]bool{}

	arb := testes[0]
	rArb, err := buscar(ctx, o, u, cli, lim, arb.origem)
	if err != nil {
		return nil, nil, fmt.Errorf("a origem-isca falhou: %w", err)
	}
	respo[arb.id] = rArb
	refletido[arb.id] = refletiu(rArb, arb.origem)
	matriz = append(matriz, linhaMatriz{arb, rArb, refletido[arb.id]})

	var fila []teste
	for _, t := range testes[1:] {
		if t.id == "null" {
			fila = append(fila, t)
			continue
		}
		if !refletido[arb.id] {
			fila = append(fila, t)
		}
	}
	for _, t := range fila {
		if ctx.Err() != nil {
			break
		}
		r, e := buscar(ctx, o, u, cli, lim, t.origem)
		if e != nil {
			r = resposta{erro: e.Error()}
		}
		respo[t.id] = r
		refletido[t.id] = refletiu(r, t.origem)
		matriz = append(matriz, linhaMatriz{t, r, refletido[t.id]})
	}

	for _, t := range testes {
		r, ok := respo[t.id]
		if !ok || !refletido[t.id] {
			continue
		}
		if t.id != "arbitraria" && refletido["arbitraria"] {
			continue
		}
		if a, ok := classificar(t, r, u); ok {
			achados = append(achados, a)
		}
	}
	if len(achados) == 0 {
		if a, ok := curinga(base, rArb, u); ok {
			achados = append(achados, a)
		}
	}
	return achados, matriz, nil
}

func rodar(ctx context.Context, o opcoes, u *url.URL, cli *http.Client, lim *limitador, inicio time.Time) {
	if !jsonOut {
		fmt.Printf("corsprobe %s\n\n", o.url)
		fmt.Printf("  %-52s %-16s %-6s %s\n", "origem testada", "ACAO refletida?", "creds", "resposta")
	}

	achados, matriz, err := avaliar(ctx, o, u, cli, lim)
	if err != nil {
		die(inicio, err)
	}

	var base resposta
	for _, lm := range matriz {
		if lm.t.id == "base" {
			base = lm.r
		}
		linha(o, lm.t, lm.r, lm.refl)
	}

	for _, a := range achados {
		relatar(o, a)
	}

	if !jsonOut {
		fmt.Println()
		if len(achados) == 0 {
			acaoBase := "ausente"
			if base.acaoPresente {
				acaoBase = base.acao
			}
			fmt.Printf("nada a confirmar: sem reflexão de Origin e sem curinga. ACAO de controle = %s\n", acaoBase)
		} else {
			for _, a := range achados {
				fmt.Printf("ACHADO %s [%s]\n  %s\n  %s\n  repro: %s\n\n",
					a.ftype, a.sev, a.titulo, a.detail, curlRepro(o, a.origem))
			}
		}
	}

	fr, iv := lim.resumo()
	extra := evt{}
	if fr > 0 {
		extra["rate_limited"] = fr
		extra["intervalo_final_ms"] = iv.Milliseconds()
	}
	fim(inicio, true, "", extra)
}

func montarTestes(u *url.URL) []teste {
	host := u.Hostname()
	esq := u.Scheme
	if esq == "" {
		esq = "https"
	}
	tok := token6()
	apx := apex(host)

	ts := []teste{
		{"arbitraria", "https://corsprobe-" + tok + ".example", "origem arbitraria (qualquer site)"},
		{"null", "null", "Origin: null (iframe sandbox / data: / redirect)"},
		{"subdominio", esq + "://corsprobe-" + tok + "." + apx, "subdominio arbitrario de " + apx},
		{"prefixo", esq + "://" + host + ".corsprobe-" + tok + ".example", "bypass por startsWith(" + host + ")"},
		{"sufixo", esq + "://corsprobe" + tok + apx, "bypass por endsWith(" + apx + ")"},
	}
	if h := trocarPrimeiroPonto(host); h != "" {
		ts = append(ts, teste{"ponto", esq + "://" + h, "regex com ponto nao escapado"})
	}
	if u.Scheme == "https" {
		ts = append(ts, teste{"esquema", "http://" + host, "downgrade de esquema (http)"})
	}
	return ts
}

func refletiu(r resposta, origem string) bool {
	if !r.acaoPresente {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(r.acao), strings.TrimSpace(origem))
}

func classificar(t teste, r resposta, u *url.URL) (achado, bool) {
	cred := r.acac
	acaoDesc := fmt.Sprintf("Access-Control-Allow-Origin: %s", r.acao)
	credDesc := "sem Access-Control-Allow-Credentials"
	if cred {
		credDesc = "Access-Control-Allow-Credentials: true"
	}
	base := fmt.Sprintf("origem enviada: %s | %s | %s | status %d, %d bytes.",
		t.origem, acaoDesc, credDesc, r.status, r.tam)

	sub := func(alto, baixo string) string {
		if cred {
			return alto
		}
		return baixo
	}
	sev := func(alto, baixo string) string {
		if cred {
			return alto
		}
		return baixo
	}

	switch t.id {
	case "arbitraria":
		return achado{
			ftype:  "cors-origem-refletida",
			sev:    sev("high", "low"),
			titulo: sub("reflete origem arbitraria COM credenciais: qualquer site le a resposta autenticada", "reflete origem arbitraria, mas sem credenciais (le apenas dado nao autenticado)"),
			origem: t.origem,
			detail: base + sub(" Uma pagina em qualquer dominio faz fetch com credentials:'include' e le o corpo desta resposta.", " Sem credenciais, so vaza o que ja e publico; vira achado se o endpoint depende de IP/rede em vez de cookie."),
		}, true
	case "null":
		return achado{
			ftype:  "cors-null-confiavel",
			sev:    sev("high", "low"),
			titulo: sub("confia em Origin: null COM credenciais", "reflete Origin: null, mas sem credenciais"),
			origem: t.origem,
			detail: base + sub(" Um <iframe sandbox> ou documento data: manda Origin: null e le a resposta autenticada.", ""),
		}, true
	case "subdominio":
		return achado{
			ftype:  "cors-subdominio-confiavel",
			sev:    sev("med", "info"),
			titulo: sub("confia em qualquer subdominio de "+apex(u.Hostname())+" COM credenciais", "reflete qualquer subdominio, sem credenciais"),
			origem: t.origem,
			detail: base + " Pivo: exige um subdominio controlavel (XSS, subdomain takeover, ou app de terceiro hospedado num subdominio).",
		}, true
	case "esquema":
		return achado{
			ftype:  "cors-bypass-parser",
			sev:    sev("high", "low"),
			titulo: sub("aceita a mesma origem via http (downgrade de esquema) COM credenciais", "aceita origem via http, sem credenciais"),
			origem: t.origem,
			detail: base + " O alvo e https mas a checagem ignora o esquema; um atacante na rede (MITM) serve http e le a resposta.",
		}, true
	default:
		comoRegistrar := map[string]string{
			"prefixo": "registrar um dominio que COMECA com o host do alvo (checagem por startsWith)",
			"sufixo":  "registrar um dominio que TERMINA com o dominio do alvo (checagem por endsWith/substring)",
			"ponto":   "registrar um dominio que casa com o regex de ponto nao escapado do alvo",
		}
		return achado{
			ftype:  "cors-bypass-parser",
			sev:    sev("high", "low"),
			titulo: sub("checagem de origem burlavel COM credenciais ("+t.id+")", "checagem de origem burlavel ("+t.id+"), sem credenciais"),
			origem: t.origem,
			detail: base + " Exploracao: " + comoRegistrar[t.id] + ".",
		}, true
	}
}

func curinga(base, arb resposta, u *url.URL) (achado, bool) {
	star := ""
	if strings.TrimSpace(base.acao) == "*" {
		star = base.acao
	} else if strings.TrimSpace(arb.acao) == "*" {
		star = arb.acao
	}
	if star == "" {
		return achado{}, false
	}
	nota := "O navegador nao anexa credenciais a um curinga, entao dado autenticado nao vaza; achado so se o corpo publico for sensivel."
	if base.acac || arb.acac {
		nota = "Curinga + Access-Control-Allow-Credentials: true e uma config quebrada (o navegador recusa a combinacao), mas clientes nao-browser a honram."
	}
	return achado{
		ftype:  "cors-curinga",
		sev:    "info",
		titulo: "Access-Control-Allow-Origin: * (leitura cross-origin de dado publico)",
		origem: "*",
		detail: fmt.Sprintf("Access-Control-Allow-Origin: %s no endpoint %s. %s", star, u.String(), nota),
	}, true
}

func buscar(ctx context.Context, o opcoes, u *url.URL, cli *http.Client, lim *limitador, origem string) (resposta, error) {
	if err := lim.esperar(ctx); err != nil {
		return resposta{}, err
	}
	req, err := http.NewRequestWithContext(ctx, o.metodo, u.String(), nil)
	if err != nil {
		return resposta{}, err
	}
	req.Header.Set("User-Agent", o.ua)
	req.Header.Set("Accept", "*/*")
	for _, h := range o.headers {
		if i := strings.IndexByte(h, ':'); i > 0 {
			req.Header.Set(strings.TrimSpace(h[:i]), strings.TrimSpace(h[i+1:]))
		}
	}
	if origem != "" {
		req.Header.Set("Origin", origem)
	}

	t0 := time.Now()
	resp, err := cli.Do(req)
	if err != nil {
		return resposta{}, err
	}
	defer resp.Body.Close()
	lim.observar(resp)
	b, _ := io.ReadAll(io.LimitReader(resp.Body, o.maxCorpo))

	acao := resp.Header.Get("Access-Control-Allow-Origin")
	_, acaoPresente := resp.Header["Access-Control-Allow-Origin"]
	acac := strings.EqualFold(strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Credentials")), "true")

	return resposta{
		status:       resp.StatusCode,
		acao:         acao,
		acaoPresente: acaoPresente,
		acac:         acac,
		vary:         resp.Header.Get("Vary"),
		tam:          len(b),
		soma:         fmt.Sprintf("%x", sha256.Sum256(b))[:16],
		ms:           int(time.Since(t0).Milliseconds()),
	}, nil
}

func linha(o opcoes, t teste, r resposta, refl bool) {
	if jsonOut {
		emit("log", evt{"msg": fmt.Sprintf("teste=%s origem=%q acao=%q acac=%v status=%d refletido=%v",
			t.id, t.origem, r.acao, r.acac, r.status, refl)})
		return
	}
	origemMostra := t.origem
	if t.id == "base" {
		origemMostra = t.rotulo
	} else {
		origemMostra = fmt.Sprintf("%s (%s)", t.origem, t.id)
	}
	if len(origemMostra) > 52 {
		origemMostra = origemMostra[:49] + "..."
	}
	refletidoTxt := "nao"
	if r.erro != "" {
		refletidoTxt = "erro"
	} else if refl {
		refletidoTxt = ">> SIM"
	} else if r.acaoPresente {
		refletidoTxt = "fixo:" + curto(r.acao, 8)
	} else if t.id == "base" {
		refletidoTxt = "-"
	}
	cred := "-"
	if r.acac {
		cred = "true"
	}
	fmt.Printf("  %-52s %-16s %-6s status %d, %d B\n", origemMostra, refletidoTxt, cred, r.status, r.tam)
}

func relatar(o opcoes, a achado) {
	emit("finding", evt{
		"ftype": a.ftype, "sev": a.sev, "title": a.titulo, "detail": a.detail,
		"url":  o.url,
		"cmds": []string{curlRepro(o, a.origem), toolRepro(o)},
	})
}

func curlRepro(o opcoes, origem string) string {
	var b strings.Builder
	b.WriteString("curl -sS -D- -o /dev/null")
	if o.insecure {
		b.WriteString(" -k")
	}
	if o.metodo != "GET" {
		b.WriteString(" -X " + o.metodo)
	}
	b.WriteString(" -H " + citar("Origin: "+origem))
	for _, h := range o.headers {
		b.WriteString(" -H " + citar(h))
	}
	b.WriteString(" " + citar(o.url))
	return b.String()
}

func toolRepro(o opcoes) string {
	var b strings.Builder
	b.WriteString(toolName + " -u " + citar(o.url))
	if o.metodo != "GET" {
		b.WriteString(" -m " + o.metodo)
	}
	for _, h := range o.headers {
		b.WriteString(" -H " + citar(h))
	}
	return b.String()
}

func apex(host string) string {
	host = strings.TrimSuffix(host, ".")
	if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	p := strings.Split(host, ".")
	if len(p) <= 2 {
		return host
	}
	return strings.Join(p[len(p)-2:], ".")
}

func trocarPrimeiroPonto(host string) string {
	i := strings.IndexByte(host, '.')
	if i < 0 {
		return ""
	}
	return host[:i] + "x" + host[i+1:]
}

func token6() string {
	b := make([]byte, 3)
	if _, err := rand.Read(b); err != nil {
		return "a1b2c3"
	}
	return hex.EncodeToString(b)
}

func curto(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func citar(s string) string {
	if s == "" || strings.ContainsAny(s, " \t'\"|;&$`()<>*?[]{}") {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	return s
}

func die(inicio time.Time, err error) {
	fmt.Fprintf(os.Stderr, "%s: %v\n", toolName, err)
	fim(inicio, false, err.Error(), nil)
	os.Exit(1)
}

func fim(inicio time.Time, ok bool, errMsg string, extra evt) {
	e := evt{"ok": ok, "count": jsonCount(), "dur_ms": time.Since(inicio).Milliseconds()}
	for k, v := range extra {
		e[k] = v
	}
	if errMsg != "" {
		e["err"] = errMsg
	}
	emit("end", e)
	flushJSON()
}
