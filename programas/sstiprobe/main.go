package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	toolName     = "sstiprobe"
	agentePadrao = "sstiprobe"
)

type listaFlag []string

func (l *listaFlag) String() string { return strings.Join(*l, ", ") }
func (l *listaFlag) Set(v string) error {
	if v = strings.TrimSpace(v); v != "" {
		*l = append(*l, v)
	}
	return nil
}

type listaCSV []string

func (l *listaCSV) String() string { return strings.Join(*l, ", ") }
func (l *listaCSV) Set(v string) error {
	for _, x := range strings.Split(v, ",") {
		if x = strings.TrimSpace(x); x != "" {
			*l = append(*l, x)
		}
	}
	return nil
}

type opcoes struct {
	url       string
	metodo    string
	corpo     string
	cookie    string
	headers   listaFlag
	injs      listaCSV
	verificar string
	threads   int
	rate      float64
	timeout   time.Duration
	listar    bool
	maxCorpo  int64
}

func uso() {
	fmt.Fprint(os.Stderr, `sstiprobe — prova injeção de template no servidor (SSTI)

Manda uma conta com fatores sorteados em nove sintaxes de template, entre dois
marcadores. Se o produto voltar no lugar da expressão, o alvo AVALIOU — e o
motor que avaliou fica identificado.

USO
  sstiprobe -u <url> -inj <ponto> [opções]

PONTOS DE INJEÇÃO (-inj, repetível; aceita vírgula)
  query:nome     parâmetro da URL          body:nome    campo do corpo (form ou JSON)
  cookie:sess    cookie                    header:Nome  cabeçalho
  path           o caminho da URL          auto         todos os detectados
  -listar        mostra os pontos que esta requisição tem, e sai

OPÇÕES
  -u   URL (com query, se houver)          -m   método (padrão: GET, ou POST com -d)
  -d   corpo                               -H   header "Chave: valor" (repetível)
  -b   cookie ("a=1; b=2")
  -verificar URL  onde procurar o resultado (SSTI de segunda ordem: o valor é
                  gravado num lugar e renderizado em outro — nome de perfil,
                  assunto de e-mail, template de fatura)
  -t   simultâneas (padrão 6)              -timeout  por requisição (padrão 12s)
  -rate  teto de requisições por segundo (0 = sem teto; aceita fração: 0.5)
  -json  NDJSON em stdout (ver ../EVENTOS.md)

EXEMPLOS
  sstiprobe -u "http://alvo.lab/perfil?nome=joao" -inj query:nome
  sstiprobe -u http://alvo.lab/api/render -d '{"tpl":"oi"}' \
            -H "Content-Type: application/json" -inj body:tpl
  sstiprobe -u http://alvo.lab/perfil -d "nome=joao" -inj body:nome \
            -verificar http://alvo.lab/perfil/joao
`)
}

func parse(args []string) opcoes {
	var o opcoes
	fs := flag.NewFlagSet(toolName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = uso
	fs.StringVar(&o.url, "u", "", "")
	fs.StringVar(&o.metodo, "m", "", "")
	fs.StringVar(&o.corpo, "d", "", "")
	fs.StringVar(&o.cookie, "b", "", "")
	fs.Var(&o.headers, "H", "")
	fs.Var(&o.injs, "inj", "")
	fs.StringVar(&o.verificar, "verificar", "", "")
	fs.IntVar(&o.threads, "t", 6, "")
	fs.Float64Var(&o.rate, "rate", 0, "")
	fs.DurationVar(&o.timeout, "timeout", 12*time.Second, "")
	fs.BoolVar(&o.listar, "listar", false, "")
	fs.BoolVar(&jsonOut, "json", false, "")
	fs.Int64Var(&o.maxCorpo, "maxcorpo", 1024*1024, "")

	if err := fs.Parse(args); err != nil {
		uso()
		fmt.Fprintf(os.Stderr, "\n%s: %v\n", toolName, err)
		os.Exit(2)
	}
	if o.url == "" {
		uso()
		fmt.Fprintf(os.Stderr, "\n%s: falta -u\n", toolName)
		os.Exit(2)
	}
	if o.rate < 0 {
		uso()
		fmt.Fprintf(os.Stderr, "\n%s: -rate não pode ser negativo\n", toolName)
		os.Exit(2)
	}
	if o.threads < 1 {
		o.threads = 1
	}
	return o
}

func diga(format string, a ...any) {
	if jsonOut {
		return
	}
	fmt.Printf(format+"\n", a...)
}

func token(prefixo string) string {
	const letras = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 7)
	for i := range b {
		b[i] = letras[rand.Intn(len(letras))]
	}
	return prefixo + string(b)
}

func novaConta() conta {
	a := 1000 + rand.Intn(9000)
	b := 1000 + rand.Intn(9000)
	return conta{A: a, B: b, Esperado: fmt.Sprint(a * b)}
}

type resultado struct {
	Ponto  ponto
	Motor  motor
	Conta  conta
	Entre  string
	Motivo string
	Onde   string
}

func main() {
	o := parse(os.Args[1:])
	inicio := time.Now()
	if jsonOut {
		jsonW = bufio.NewWriter(os.Stdout)
		jsonEnc = json.NewEncoder(jsonW)
	}
	emit("begin", evt{"v": 1, "argv": os.Args[1:], "start": inicio.UTC().Format(time.RFC3339)})

	req, err := novoPedido(o.url, o.metodo, o.corpo, o.headers, o.cookie)
	if err != nil {
		die(inicio, err)
	}

	if o.listar {
		ps := req.Descobrir()
		diga("%s %s", req.Metodo, req.URL)
		if len(ps) == 0 {
			diga("nenhum ponto: a URL não tem query e o corpo está vazio")
		}
		for _, p := range ps {
			diga("  %-16s valor atual: %s", p.String(), cortar(p.Valor, 60))
			emit("ponto", evt{"tipo": p.Tipo, "nome": p.Nome, "valor": p.Valor})
		}
		fim(inicio, true, "", nil)
		return
	}

	pontos, err := req.Resolver(o.injs)
	if err != nil {
		die(inicio, err)
	}

	cliente := &http.Client{
		Timeout:       o.timeout,
		Transport:     &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	ctx, cancelar := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancelar()
	lim := novoLimitador(o.rate)

	total := len(pontos) * len(motores)
	fmt.Fprintf(os.Stderr, "%s: %d ponto(s) × %d sintaxe(s) = %d requisição(ões)%s\n",
		toolName, len(pontos), len(motores), total, tetoEmTexto(o.rate, total))
	for _, p := range pontos {
		fmt.Fprintf(os.Stderr, "  ponto: %s\n", p.String())
	}

	saida := make(chan resultado, 8)
	var wg sync.WaitGroup
	vagas := make(chan struct{}, o.threads)
	var ecos int64
	var mu sync.Mutex

	go func() {
		for _, pt := range pontos {
			for _, m := range motores {
				if ctx.Err() != nil {
					break
				}
				wg.Add(1)
				vagas <- struct{}{}
				go func(pt ponto, m motor) {
					defer wg.Done()
					defer func() { <-vagas }()
					r, estado := tentar(ctx, cliente, req, pt, m, o, lim)
					if estado == "eco" {
						mu.Lock()
						ecos++
						mu.Unlock()
						return
					}
					if estado == "ok" {
						saida <- r
					}
				}(pt, m)
			}
		}
		wg.Wait()
		close(saida)
	}()

	confirmados := map[string]bool{}
	achou := 0
	for r := range saida {
		if confirmados[r.Ponto.String()] {
			continue
		}
		confirmados[r.Ponto.String()] = true
		achou++
		r.Motivo = desempatar(ctx, cliente, req, r, o, lim)
		reportar(r, o)
	}

	freadas, intervalo := lim.resumo()
	if achou == 0 {
		diga("nada confirmado: nenhuma das %d sintaxes foi avaliada.", len(motores))
		if ecos > 0 {
			diga("O alvo REFLETIU o payload %d vez(es) sem avaliá-lo — reflexão não é SSTI "+
				"(mas pode ser XSS: veja o xssprobe).", ecos)
		}
		diga("Isso NÃO quer dizer que a aplicação é segura — quer dizer que ESTES pontos não renderizam template.")
		if freadas > 0 {
			diga("Atenção: o alvo devolveu %d resposta(s) 429/503; resposta freada não vale como \"não vulnerável\".", freadas)
		}
	}
	extra := evt{}
	if freadas > 0 {
		extra["rate_limited"] = freadas
		extra["intervalo_final_ms"] = intervalo.Milliseconds()
	}
	fim(inicio, ctx.Err() == nil,
		map[bool]string{true: "", false: "interrompido por sinal"}[ctx.Err() == nil], extra)
}

func tetoEmTexto(rate float64, total int) string {
	if rate <= 0 {
		return ""
	}
	d := time.Duration(float64(total) / rate * float64(time.Second))
	return fmt.Sprintf(", a no máximo %g req/s (~%s)", rate, d.Round(time.Second))
}

func tentar(ctx context.Context, c *http.Client, p *pedido, pt ponto, m motor, o opcoes, lim *limitador) (resultado, string) {
	ct := novaConta()
	ini, fim := token("z"), token("q")
	corpo, url, ok := mandar(ctx, c, p, pt, m.payload(ct, ini, fim), o, lim)
	if !ok {
		return resultado{}, "nada"
	}
	if o.verificar != "" {
		if c2, ok := buscarURL(ctx, c, o.verificar, o, lim); ok && strings.Contains(c2, ini) {
			corpo, url = c2, o.verificar
		}
	}
	entre, achou := avaliou(corpo, ct, ini, fim)
	if !achou {
		return resultado{}, "nada"
	}
	if strings.Contains(entre, ct.Esperado) {
		return resultado{Ponto: pt, Motor: m, Conta: ct, Entre: entre, Onde: url}, "ok"
	}
	if ecoou(entre, ct) {
		return resultado{}, "eco"
	}
	return resultado{}, "nada"
}

func desempatar(ctx context.Context, c *http.Client, p *pedido, r resultado, o opcoes, lim *limitador) string {
	d, tem := desempates[r.Motor.Molde]
	if !tem {
		return ""
	}
	ini, fim := token("z"), token("q")
	valor := ini + fmt.Sprintf(r.Motor.Molde, d.Expr) + fim
	corpo, _, ok := mandar(ctx, c, p, r.Ponto, valor, o, lim)
	if !ok {
		return ""
	}
	if o.verificar != "" {
		if c2, ok := buscarURL(ctx, c, o.verificar, o, lim); ok && strings.Contains(c2, ini) {
			corpo = c2
		}
	}
	entre, achou := avaliou(corpo, conta{}, ini, fim)
	if !achou {
		return ""
	}
	for esperado, quem := range d.Quando {
		if strings.Contains(entre, esperado) {
			return fmt.Sprintf("%s (%s devolveu %q)", quem, d.Expr, entre)
		}
	}
	return fmt.Sprintf("desempate inconclusivo: %s devolveu %q", d.Expr, cortar(entre, 60))
}

func mandar(ctx context.Context, c *http.Client, p *pedido, pt ponto, valor string, o opcoes, lim *limitador) (string, string, bool) {
	r, err := p.Montar(pt, valor)
	if err != nil {
		return "", "", false
	}
	if lim.esperar(ctx) != nil {
		return "", "", false
	}
	resp, err := c.Do(r.WithContext(ctx))
	if err != nil {
		return "", "", false
	}
	defer resp.Body.Close()
	lim.observar(resp)
	b, _ := io.ReadAll(io.LimitReader(resp.Body, o.maxCorpo))
	return string(b), r.URL.String(), true
}

func buscarURL(ctx context.Context, c *http.Client, alvo string, o opcoes, lim *limitador) (string, bool) {
	r, err := http.NewRequestWithContext(ctx, "GET", alvo, nil)
	if err != nil {
		return "", false
	}
	r.Header.Set("User-Agent", agentePadrao)
	if lim.esperar(ctx) != nil {
		return "", false
	}
	resp, err := c.Do(r)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	lim.observar(resp)
	b, _ := io.ReadAll(io.LimitReader(resp.Body, o.maxCorpo))
	return string(b), true
}

func reportar(r resultado, o opcoes) {
	diga("SSTI CONFIRMADO em %s", r.Ponto.String())
	diga("  motor   : %s", r.Motor.Nome)
	if r.Motivo != "" {
		diga("  qual    : %s", r.Motivo)
	}
	diga("  payload : %s", fmt.Sprintf(r.Motor.Molde, r.Conta.expr()))
	diga("  prova   : a expressão virou %q (%d*%d) — a conta não estava no que foi enviado",
		r.Entre, r.Conta.A, r.Conta.B)
	diga("  escalada: %s", r.Motor.Escalada)
	diga("            (impressa, NÃO disparada: avaliar expressão ≠ executar comando)")
	cmd := comandoDeRepro(o, r)
	diga("  repetir : %s\n", cmd)

	emit("finding", evt{
		"ftype": "ssti-confirmada", "sev": "high",
		"title": "SSTI em " + r.Ponto.String() + " (" + r.Motor.Nome + ")",
		"detail": fmt.Sprintf("a expressão %s foi avaliada e devolveu %q. %s "+
			"Caminho de escalada para este motor (não executado): %s",
			fmt.Sprintf(r.Motor.Molde, r.Conta.expr()), r.Entre,
			map[bool]string{true: r.Motivo + ".", false: ""}[r.Motivo != ""], r.Motor.Escalada),
		"url":  r.Onde,
		"cmds": []string{cmd},
	})
}

func comandoDeRepro(o opcoes, r resultado) string {
	var b strings.Builder
	b.WriteString(toolName + " -u " + citar(o.url))
	if o.metodo != "" {
		b.WriteString(" -m " + o.metodo)
	}
	if o.corpo != "" {
		b.WriteString(" -d " + citar(o.corpo))
	}
	for _, h := range o.headers {
		b.WriteString(" -H " + citar(h))
	}
	if o.cookie != "" {
		b.WriteString(" -b " + citar(o.cookie))
	}
	b.WriteString(" -inj " + citar(r.Ponto.String()))
	if o.verificar != "" {
		b.WriteString(" -verificar " + citar(o.verificar))
	}
	if o.rate > 0 {
		b.WriteString(fmt.Sprintf(" -rate %g", o.rate))
	}
	return b.String()
}

func citar(s string) string {
	if s == "" || strings.ContainsAny(s, " \t'\"|;&$`()<>*?[]{}") {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	return s
}

func cortar(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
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
