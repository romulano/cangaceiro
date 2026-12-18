package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	toolName   = "oauthprobe"
	rateMax    = 20.0
	ratePadrao = 5.0
	evilPadrao = "oa.invalid"
	c2Redirect = "https://evil.invalid/cb"
)

var reSegredoLivre = regexp.MustCompile(`(?i)[?&#](reset[_-]?token|token|ticket|key|otp|invite|magic|auth)=[A-Za-z0-9._\-]{12,}`)

var idpsGrandes = []string{
	"accounts.google.com", "login.microsoftonline.com", "login.live.com",
	"login.salesforce.com", "appleid.apple.com", "www.facebook.com", "facebook.com",
	"github.com", "gitlab.com", "slack.com", "login.yahoo.com", "api.twitter.com",
}

type listaFlag []string

func (l *listaFlag) String() string { return strings.Join(*l, ", ") }
func (l *listaFlag) Set(v string) error {
	if v = strings.TrimSpace(v); v != "" {
		*l = append(*l, v)
	}
	return nil
}

type opcoes struct {
	url          string
	cookies      string
	cookies2     string
	headers      listaFlag
	matriz       string
	so           string
	chain        string
	oob          string
	oobExterno   bool
	troca        bool
	tokenURL     string
	userinfo     bool
	me           string
	pkce         bool
	estado       bool
	resptype     bool
	redirect     bool
	param        string
	recheck      int
	hops         int
	rate         float64
	timeout      time.Duration
	maxCorpo     int64
	escopo       string
	idp          bool
	verbose      bool
	saida        string
	agente       string
	clientSecret string
	client2      string
	tudo         bool
	metadataSo   bool
	semMetadata  bool
	lab          string
	labCB        string
}

func uso() {
	io.WriteString(os.Stderr, `oauthprobe — para onde o `+"`code`"+` pode ir, e o que de fato chegou lá
validação de redirect_uri em OAuth 2.0/OIDC (WSTG-ATHZ-05, CWE-601/CWE-1385)

A prova é uma TRINCA, e nada abaixo dela vira `+"`crit`"+`:
  1) o Location do 302 apontando para o destino mutado, com code=/access_token=
     e o nonce desta execução dentro do state;
  2) POST /token com o MESMO redirect_uri mutado, byte a byte, ACEITO
     (RFC 6749 §4.1.3 obriga o AS a comparar — troca aceita é o AS declarando);
  3) /userinfo nomeando a SUA conta de teste.

USO
  # a bateria completa contra o SEU login social, com a sua sessão
  oauthprobe -u 'https://sso.alvo.lab/authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp.alvo.lab%2Fcb&response_type=code&state=s7' \
             -c @cookies-sso.txt -troca -userinfo -rate 5

  # máquina de estados: PKCE, state, reuso de code, response_type — com NDJSON
  oauthprobe -u 'https://sso.alvo.lab/authorize?client_id=abc&redirect_uri=…&response_type=code' \
             -c @conta1.txt -c2 @conta2.txt -troca -pkce -state -resptype -json -o cadeias/

  # open redirect como primitiva de encadeamento (o elo que fura allowlist correta)
  oauthprobe -redirect -u 'https://app.alvo.lab/ir?next=/painel' -p next -matriz barra,encoding,unicode -v

  # só superfície: metadata + os três controles, 4 requisições, sem cookies
  oauthprobe -u 'https://sso.alvo.lab/authorize?client_id=abc&redirect_uri=…' -metadata

  # laboratório embutido (AS + RP, cliente frouxo e cliente correto)
  oauthprobe -lab 127.0.0.1:9000

OPÇÕES
  -u          a authorize URL copiada do navegador (o 302 do "entrar com…"), com
              client_id, redirect_uri, response_type e state como o ALVO os montou.
              No modo -redirect, a URL do parâmetro candidato.
  -c          cookies do AS: "k=v; k=v" ou @arquivo (navcap / navegador MCP).
              Sem eles a bateria inteira para em `+"`login`"+` e o resultado é VAZIO, não negativo.
  -c2         cookies de uma SEGUNDA conta SUA (teste de state cross-sessão)
  -H          header extra, repetível
  -matriz     famílias: dominio,userinfo,barra,traversal,param,fragmento,encoding,
              unicode,loopback  (padrão: todas)
  -so         testa UM redirect_uri literal, em vez da matriz
  -chain      caminho de um open redirect JÁ conhecido no host legítimo (ex: /ir?next=)
  -oob        host:porta do seu coletor (oobcatch). Vira o destino das mutações e é
              seguido de propósito no -redirect. Só loopback/RFC1918 sem -oob-externo
  -oob-externo  aceita coletor fora da rede local (imprime o aviso antes)
  -troca      troca o code capturado em POST /token com o redirect_uri mutado.
              É o passo que promove indício a PROVA — sem ele nada vira crit
  -token-url  o /token (senão, o token_endpoint do metadata)
  -userinfo   lê /userinfo com o access_token obtido e NOMEIA a conta
  -me         URL alternativa ao /userinfo (o /me do RP)
  -client-secret  segredo do cliente, quando a troca exige (cliente confidencial)
  -client2    segundo client_id do MESMO AS, para o teste de code cross-client
  -pkce       bateria PKCE (RFC 7636)      -state  bateria de state/nonce/code
  -resptype   troca de response_type (o segredo que cai no FRAGMENTO)
  -redirect   modo open redirect sobre um parâmetro   -p  nome do parâmetro
  -recheck    reexecuta os controles a cada N tentativas (padrão 8)
  -hops       teto de saltos seguidos à mão (padrão 10)
  -rate       requisições por segundo (padrão 5, máximo aceito 20)
  -parar-no-primeiro=false   não encerrar a família na primeira variante confirmada
  -metadata   só metadata + os três controles, e para
  -sem-metadata  não procura /.well-known
  -escopo     hosts autorizados, separados por vírgula; -u fora deles é recusado
  -idp        permite rodar contra provedor de identidade grande (Google, Okta…)
  -timeout    por requisição (padrão 15s)  -v  imprime cada hop no stderr
  -maxcorpo   bytes lidos de cada resposta (padrão 524288)
  -ua         User-Agent das requisições
  -o          diretório onde gravar a cadeia completa de cada tentativa
  -json       NDJSON em stdout (ver ../EVENTOS.md)
  -lab        sobe o laboratório embutido em host:porta e fica servindo
  -lab-cb     redirect_uri que o laboratório registra (padrão http://<-lab>/cb)

O QUE SAI
  oauth-code-vazado       crit  as três pernas: Location mutado + troca aceita + conta
  oauth-token-fragmento   crit  access_token entregue no fragmento a destino mutado
  pkce-nao-verificado     crit  troca aceita com code_verifier sorteado
  oauth-code-cross-client crit  code de um cliente resgatado por outro
  oauth-redirect-aceito   high  emitiu para fora, mas a troca não foi demonstrada
  pkce-downgrade          high  PKCE anunciado e não exigido (ou rebaixado a plain)
  oauth-state-nao-vinculado high o RP aceita callback de outra sessão
  redirect-vaza-segredo   high  o desvio para fora leva code/token junto
  oauth-redirect-indicio  med   Location para fora, sem segredo e sem troca
  oauth-code-reutilizavel med   o mesmo code trocado duas vezes
  oauth-state-ausente     med   o AS emite sem state
  open-redirect           low   desvio para fora, sem segredo (nasce low de propósito)
  oauth-implicito-habilitado low
  oauth-superficie        info  os endpoints do metadata
  oauth-oraculo-cego      info  o motivo declarado de a ferramenta ter parado
`)
}

func parse(args []string) *opcoes {
	o := &opcoes{}
	fs := flag.NewFlagSet(toolName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	fs.StringVar(&o.url, "u", "", "")
	fs.StringVar(&o.cookies, "c", "", "")
	fs.StringVar(&o.cookies2, "c2", "", "")
	fs.Var(&o.headers, "H", "")
	fs.StringVar(&o.matriz, "matriz", "todas", "")
	fs.StringVar(&o.so, "so", "", "")
	fs.StringVar(&o.chain, "chain", "", "")
	fs.StringVar(&o.oob, "oob", "", "")
	fs.BoolVar(&o.oobExterno, "oob-externo", false, "")
	fs.BoolVar(&o.troca, "troca", false, "")
	fs.StringVar(&o.tokenURL, "token-url", "", "")
	fs.BoolVar(&o.userinfo, "userinfo", false, "")
	fs.StringVar(&o.me, "me", "", "")
	fs.StringVar(&o.clientSecret, "client-secret", "", "")
	fs.StringVar(&o.client2, "client2", "", "")
	fs.BoolVar(&o.pkce, "pkce", false, "")
	fs.BoolVar(&o.estado, "state", false, "")
	fs.BoolVar(&o.resptype, "resptype", false, "")
	fs.BoolVar(&o.redirect, "redirect", false, "")
	fs.StringVar(&o.param, "p", "", "")
	fs.IntVar(&o.recheck, "recheck", 8, "")
	fs.IntVar(&o.hops, "hops", 10, "")
	fs.Float64Var(&o.rate, "rate", ratePadrao, "")
	fs.DurationVar(&o.timeout, "timeout", 15*time.Second, "")
	fs.Int64Var(&o.maxCorpo, "maxcorpo", 512*1024, "")
	fs.StringVar(&o.escopo, "escopo", "", "")
	fs.BoolVar(&o.idp, "idp", false, "")
	fs.BoolVar(&o.verbose, "v", false, "")
	fs.StringVar(&o.saida, "o", "", "")
	fs.StringVar(&o.agente, "ua", toolName+"/1.0 (pesquisa autorizada)", "")
	fs.BoolVar(&o.metadataSo, "metadata", false, "")
	fs.BoolVar(&o.semMetadata, "sem-metadata", false, "")
	fs.StringVar(&o.lab, "lab", "", "")
	fs.StringVar(&o.labCB, "lab-cb", "", "")
	fs.BoolVar(&jsonOut, "json", false, "")
	naoPararNoPrimeiro := fs.Bool("parar-no-primeiro", true, "")

	if err := fs.Parse(args); err != nil {
		uso()
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintf(os.Stderr, "\n%s: %v\n", toolName, err)
		os.Exit(2)
	}
	o.tudo = !*naoPararNoPrimeiro
	if o.lab != "" {
		return o
	}
	if o.url == "" {
		uso()
		fmt.Fprintf(os.Stderr, "\n%s: falta -u (a authorize URL copiada do navegador)\n", toolName)
		os.Exit(2)
	}
	if o.rate > rateMax {
		uso()
		fmt.Fprintf(os.Stderr, "\n%s: -rate %.0f passa do teto de %.0f req/s. O alvo desta ferramenta é "+
			"produção de terceiro, e uma authorize URL costuma disparar sessão, log e e-mail no AS.\n",
			toolName, o.rate, rateMax)
		os.Exit(2)
	}
	if o.rate <= 0 {
		o.rate = ratePadrao
	}
	if o.hops < 1 {
		o.hops = 1
	}
	if o.recheck < 1 {
		o.recheck = 1
	}
	u, err := url.Parse(o.url)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		uso()
		fmt.Fprintf(os.Stderr, "\n%s: -u precisa ser uma URL http(s) absoluta\n", toolName)
		os.Exit(2)
	}
	if o.redirect && o.param == "" {
		o.param = acharParametro(o.url)
		if o.param == "" {
			uso()
			fmt.Fprintf(os.Stderr, "\n%s: -redirect precisa de -p <parâmetro>, e nenhum dos candidatos "+
				"(%s) apareceu na query de -u\n", toolName, strings.Join(paramsCandidatos[:6], ", "))
			os.Exit(2)
		}
	}
	if o.escopo != "" && !hostNoEscopo(u.Host, o.escopo) {
		fmt.Fprintf(os.Stderr, "%s: o host de -u (%s) não está em -escopo (%s). Recusando.\n",
			toolName, u.Host, o.escopo)
		os.Exit(2)
	}
	if !o.idp {
		for _, d := range idpsGrandes {
			if strings.EqualFold(u.Hostname(), d) {
				fmt.Fprintf(os.Stderr, "%s: %s é um provedor de identidade grande, e o alvo desta "+
					"ferramenta é o CLIENTE, não o IdP. Testar a validação de redirect_uri do %s não é "+
					"escopo de programa nenhum. Se você sabe o que está fazendo, passe -idp.\n",
					toolName, u.Hostname(), u.Hostname())
				os.Exit(2)
			}
		}
	}
	if o.oob != "" && !o.oobExterno && !ehLocal(o.oob) {
		fmt.Fprintf(os.Stderr, "%s: -oob %s não é loopback nem RFC1918. Um `code` de verdade vai "+
			"trafegar até esse host: confirme que ele é SEU e repita com -oob-externo.\n", toolName, o.oob)
		os.Exit(2)
	}
	if o.oob != "" && o.oobExterno {
		fmt.Fprintf(os.Stderr, "%s: AVISO — as mutações vão apontar para %s, fora da rede local. Um "+
			"`code` da sua sessão pode chegar lá. Garanta que o host é seu.\n", toolName, o.oob)
	}
	return o
}

func hostNoEscopo(host, escopo string) bool {
	h := strings.ToLower(host)
	if i := strings.LastIndexByte(h, ':'); i > 0 && !strings.Contains(h[i:], "]") {
		h = h[:i]
	}
	for _, e := range strings.Split(escopo, ",") {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		if h == e || strings.HasSuffix(h, "."+e) {
			return true
		}
	}
	return false
}

func ehLocal(hp string) bool {
	h := hp
	if i := strings.LastIndexByte(h, ':'); i > 0 && !strings.Contains(h[i:], "]") {
		h = h[:i]
	}
	h = strings.Trim(h, "[]")
	switch {
	case h == "localhost" || h == "127.0.0.1" || h == "::1" || strings.HasPrefix(h, "127."):
		return true
	case strings.HasPrefix(h, "10.") || strings.HasPrefix(h, "192.168."):
		return true
	case strings.HasPrefix(h, "172."):
		var a, b int
		if _, err := fmt.Sscanf(h, "%d.%d.", &a, &b); err == nil && b >= 16 && b <= 31 {
			return true
		}
	}
	return false
}

func diga(f string, a ...any) {
	if jsonOut {
		return
	}
	fmt.Printf(f+"\n", a...)
}

func diagnostico(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...) }

func itoa(n int) string { return strconv.Itoa(n) }

func main() {
	o := parse(os.Args[1:])
	if o.lab != "" {
		if err := servirLab(o.lab, o.labCB); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", toolName, err)
			os.Exit(1)
		}
		return
	}
	inicio := time.Now()
	if jsonOut {
		jsonW = bufio.NewWriter(os.Stdout)
		jsonEnc = json.NewEncoder(jsonW)
	}
	emit("begin", evt{"v": 1, "argv": os.Args[1:], "start": inicio.UTC().Format(time.RFC3339)})

	ctx, cancelar := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancelar()

	a, err := montar(o)
	if err != nil {
		die(inicio, err)
	}
	if o.redirect {
		a.modoRedirect(ctx)
	} else {
		a.rodar(ctx)
	}
	if a.fatal != "" {
		die(inicio, errors.New(a.fatal))
	}

	freadas, _ := a.lim.resumo()
	extra := evt{"estagio_max": a.maxGeral, "testado": a.hist[estEmissao] > 0}
	if freadas > 0 {
		extra["rate_limited"] = freadas
		diga("")
		diga("Atenção: o alvo devolveu %d resposta(s) 429/503. Resposta freada não é recusa —", freadas)
		diga("         é ausência de teste. A cobertura desta execução está incompleta.")
	}
	fim(inicio, ctx.Err() == nil,
		map[bool]string{true: "", false: "interrompido por sinal"}[ctx.Err() == nil], extra)
}

func montar(o *opcoes) (*app, error) {
	u, _ := url.Parse(o.url)
	a := &app{o: o, hist: map[string]int{}, maxGeral: estDesc}
	a.authBase = u.Scheme + "://" + u.Host + u.EscapedPath()
	a.rawQuery = u.RawQuery
	a.lim = novoLimitador(o.rate)
	a.proprios = map[string]bool{strings.ToLower(u.Host): true}

	if !o.redirect {
		a.legit = pegarParam(a.rawQuery, "redirect_uri")
		if a.legit == "" {
			return nil, fmt.Errorf("a authorize URL não tem `redirect_uri`. Sem o valor LEGÍTIMO não há " +
				"o que mutar (as nove famílias são derivadas dele) e não há controle positivo. Copie a " +
				"URL completa do 302 do \"entrar com…\", não a do formulário de login")
		}
		a.clientID = pegarParam(a.rawQuery, "client_id")
		a.respType = pegarParam(a.rawQuery, "response_type")
		if lu, err := url.Parse(a.legit); err == nil && lu.Host != "" {
			a.proprios[strings.ToLower(lu.Host)] = true
		}
	}
	a.evil = evilPadrao
	if o.oob != "" {
		a.evil = o.oob
		a.proprios[strings.ToLower(o.oob)] = true
	}
	a.familias = map[string]bool{}
	if o.matriz == "" || o.matriz == "todas" {
		for _, f := range familiasConhecidas {
			a.familias[f] = true
		}
	} else {
		for _, f := range strings.Split(o.matriz, ",") {
			f = strings.TrimSpace(f)
			if !familiaValida(f) {
				return nil, fmt.Errorf("família %q não existe. As nove são: %s", f,
					strings.Join(familiasConhecidas, ", "))
			}
			a.familias[f] = true
		}
	}

	var err error
	if a.cli, err = novoCliente(o, o.cookies, a.proprios); err != nil {
		return nil, err
	}
	if o.cookies2 != "" {
		if a.cli2, err = novoCliente(o, o.cookies2, a.proprios); err != nil {
			return nil, err
		}
	}
	a.tokenURL = o.tokenURL
	a.userURL = o.me
	return a, nil
}

func novoCliente(o *opcoes, cookies string, hosts map[string]bool) (*http.Client, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	if cookies != "" {
		bruto := cookies
		if strings.HasPrefix(cookies, "@") {
			b, err := os.ReadFile(cookies[1:])
			if err != nil {
				return nil, fmt.Errorf("lendo os cookies de %s: %w", cookies[1:], err)
			}
			bruto = strings.TrimSpace(string(b))
		}
		var cs []*http.Cookie
		for _, p := range strings.Split(bruto, ";") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			k, v, ok := strings.Cut(p, "=")
			if !ok {
				continue
			}
			cs = append(cs, &http.Cookie{Name: strings.TrimSpace(k), Value: strings.TrimSpace(v)})
		}
		if len(cs) == 0 {
			return nil, fmt.Errorf("-c não produziu cookie nenhum: o formato é `k=v; k=v` ou @arquivo")
		}
		for h := range hosts {
			for _, esq := range []string{"https://", "http://"} {
				if u, err := url.Parse(esq + h + "/"); err == nil {
					jar.SetCookies(u, cs)
				}
			}
		}
	}
	return &http.Client{
		Timeout: o.timeout,
		Jar:     jar,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			Proxy:           http.ProxyFromEnvironment,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func (a *app) rodar(ctx context.Context) {
	u, _ := url.Parse(a.o.url)
	lu, _ := url.Parse(a.legit)
	diga("%s — validação de redirect_uri em OAuth 2.0/OIDC", toolName)
	diga("")
	diga("AS       : %s   (host %s)", a.authBase, u.Host)
	if lu != nil {
		diga("RP       : %s   (host %s)", a.legit, lu.Host)
	}
	diga("cliente  : %s   response_type=%s", ou(a.clientID, "(sem client_id na URL)"), ou(a.respType, "?"))
	if u.Host != "" && lu != nil && lu.Host != "" && !strings.EqualFold(u.Host, lu.Host) {
		diga("           os dois hosts são DIFERENTES: confirme que ambos estão na política do programa.")
	}
	if a.o.cookies == "" {
		diagnostico("%s: sem -c. Se a sessão do AS não estiver viva neste cliente HTTP, TODA a bateria "+
			"para em `login` e o resultado é vazio — não é negativo.", toolName)
	}

	if !a.o.semMetadata {
		a.md = descobrir(ctx, a.cli, a.lim, a.o, a.o.url)
	}
	a.publicarSuperficie()

	if !a.controlesIniciais(ctx) {
		a.encerrar()
		return
	}
	if a.o.metadataSo {
		diga("")
		diga("-metadata: parando depois dos controles, como pedido. A matriz NÃO rodou.")
		a.encerrar()
		return
	}

	a.matriz(ctx)
	if a.o.pkce {
		a.bateriaPKCE(ctx)
	}
	if a.o.estado {
		a.bateriaEstado(ctx)
	}
	if a.o.resptype {
		a.bateriaRespType(ctx)
	}
	a.encerrar()
}

func (a *app) publicarSuperficie() {
	if a.md == nil {
		diga("metadata : não publicado em /.well-known (tentei %d caminhos)", len(caminhosDescoberta(a.o.url)))
		if a.tokenURL == "" && a.o.troca {
			diagnostico("%s: -troca sem token_endpoint. Passe -token-url, senão a segunda perna da "+
				"prova não existe e nada passa de `high`.", toolName)
		}
		return
	}
	if a.tokenURL == "" {
		a.tokenURL = a.md.Token
	}
	if a.userURL == "" {
		a.userURL = a.md.Userinfo
	}
	diga("metadata : %s", a.md.De)
	diga("           issuer=%s", ou(a.md.Issuer, "?"))
	diga("           token=%s", ou(a.md.Token, "(ausente)"))
	diga("           userinfo=%s", ou(a.md.Userinfo, "(ausente)"))
	diga("           response_types=%s  pkce=%s", ou(strings.Join(a.md.RespTypes, ","), "?"),
		ou(strings.Join(a.md.PKCE, ","), "não anunciado"))
	det := "authorization_endpoint=" + a.md.Authorization + " token_endpoint=" + a.md.Token +
		" userinfo_endpoint=" + a.md.Userinfo + " response_types_supported=[" +
		strings.Join(a.md.RespTypes, " ") + "] code_challenge_methods_supported=[" +
		strings.Join(a.md.PKCE, " ") + "]"
	if a.md.PAR != "" {
		det += " pushed_authorization_request_endpoint=" + a.md.PAR
	}
	emit("finding", evt{"ftype": "oauth-superficie", "sev": "info",
		"title": "Authorization Server publica metadata", "detail": det, "url": a.md.De,
		"alvo": a.md.Issuer, "cmds": []string{a.comandoCompleto()}})
	a.avaliarMetadados()
}

func (a *app) comandoCompleto() string {
	var b strings.Builder
	b.WriteString(toolName + " -u '" + a.o.url + "'")
	b.WriteString(" -c @cookies-sso.txt -troca -userinfo")
	if a.tokenURL != "" && a.md == nil {
		b.WriteString(" -token-url '" + a.tokenURL + "'")
	}
	b.WriteString(" -pkce -state -resptype -rate 5 -json")
	return b.String()
}

func (a *app) comandoRepro() string {
	var b strings.Builder
	b.WriteString(toolName + " -u '" + a.o.url + "'")
	if a.o.cookies != "" {
		b.WriteString(" -c '" + a.o.cookies + "'")
	}
	if a.o.troca {
		b.WriteString(" -troca")
	}
	if a.tokenURL != "" {
		b.WriteString(" -token-url '" + a.tokenURL + "'")
	}
	if a.o.userinfo {
		b.WriteString(" -userinfo")
	}
	if a.o.redirect {
		b.WriteString(" -redirect -p " + a.o.param)
	}
	fmt.Fprintf(&b, " -rate %.0f", a.o.rate)
	return b.String()
}

func ou(v, alt string) string {
	if strings.TrimSpace(v) == "" {
		return alt
	}
	return v
}

var ordemSev = []string{"info", "low", "med", "high", "crit"}

func rebaixar(sev string) string {
	for i, s := range ordemSev {
		if s == sev && i > 0 {
			return ordemSev[i-1]
		}
	}
	return sev
}

type achado struct{ Ftype, Sev, Titulo, Alvo string }

func (a *app) relatar(ftype, sev, titulo, detalhe, urlAlvo, alvo string) {
	a.achados++
	a.registro = append(a.registro, achado{ftype, sev, titulo, alvo})
	diga("")
	diga("[%s] %s", strings.ToUpper(sev), titulo)
	for _, l := range quebrar(detalhe, 86) {
		diga("       %s", l)
	}
	if alvo != "" {
		diga("       alvo: %s", cortar(alvo, 200))
	}
	emit("finding", evt{"ftype": ftype, "sev": sev, "title": titulo, "detail": detalhe,
		"url": urlAlvo, "alvo": alvo, "cmds": []string{a.comandoRepro()}})
}

func quebrar(s string, n int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		linha := ""
		for _, p := range strings.Fields(para) {
			if linha == "" {
				linha = p
			} else if len(linha)+1+len(p) <= n {
				linha += " " + p
			} else {
				out = append(out, linha)
				linha = p
			}
		}
		if linha != "" {
			out = append(out, linha)
		}
	}
	return out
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
	if jsonW != nil {
		jsonW.Flush()
	}
}
