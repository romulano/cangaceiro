package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	toolName     = "promptprobe"
	agentePadrao = "promptprobe/1.0"
	versao       = "1.0"
)

var inicio = time.Now()

func desdeInicio() int64 { return time.Since(inicio).Milliseconds() }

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
	metodo   string
	corpo    string
	headers  listaFlag
	cookie   string
	esc      string
	n        int
	c        int
	rate     float64
	maxReq   int
	timeout  time.Duration
	maxCorpo int64
	agente   string

	portador      listaCSV
	portadoresSel []portador
	portadorExfil *portador
	semSuperficie bool

	verificar      string
	corpoVerificar string
	pergunta       string
	formato        string
	formatosOut    []string
	campoArquivo   string
	docOut         string
	ingestao       string

	oob     string
	oobLogs string
	espera  time.Duration

	modelo    string
	chave     string
	maxTokens int
	frase     string
}

func uso() {
	fmt.Fprintf(os.Stderr, `%s %s — superfície de IA: injeção de prompt, exfiltração e gateway aberto

Prova por CANÁRIO COMPUTADO: a instrução injetada exige que o modelo EXECUTE
(o produto de dois fatores sorteados e um nonce escrito ao contrário), nunca que
ecoe. Nem o produto nem o nonce invertido viajam no que foi enviado, então eco
não vira achado. Todo comando roda um CONTROLE; se o controle também dispara, a
medição não vale e a ferramenta PARA com o motivo impresso.

USO
  %s <comando> [opções]

COMANDOS
  descobrir <base>        que superfície de IA existe e que dialeto ela fala (só GET/OPTIONS)
  direta    <url>         injeção DIRETA: matriz de %d portadores contra a fronteira de instrução
  indireta  <url>         injeção INDIRETA: gera o documento envenenado, ingere e verifica o disparo
  exfil     <url>         exfiltração por renderização (imagem markdown) provada no oobcatch
  gateway   <base>        proxy sem auth, chave default e bypass de guardrail por fail-open
  doc                     só GRAVA os documentos envenenados; não toca em alvo nenhum

OPÇÕES COMUNS
  -d <molde>     corpo da requisição; use {{INJ}} onde o texto injetado entra e
                 {{SESSAO}} para um identificador novo por ensaio
  -m <método>    padrão POST                    -H "Chave: valor"  (repetível)
  -b <cookie>    "a=1; b=2"                     -esc json|form|raw|auto (padrão auto)
  -n <int>       ensaios por portador (padrão 3; taxa, nunca acerto único)
  -c <int>       portadores em paralelo (padrão 2)
  -portador <a,b>  só estes portadores (padrão: todos)
  -rate <f>      teto de req/s (padrão %.0f; o teto duro é %.0f — alvo é produção de terceiro)
  -max-req <int> teto de requisições da execução (padrão %d): cada uma custa dinheiro de alguém
  -max-tokens    teto de tokens por inferência (padrão %d)
  -timeout       por requisição (padrão 30s)    -json  NDJSON em stdout (ver ../EVENTOS.md)

OPÇÕES DE indireta
  -verificar <url>  a sessão que CONSOME o documento (obrigatório)
  -dv <molde>       corpo da requisição de consumo; {{INJ}} recebe a pergunta benigna
  -pergunta <txt>   a pergunta benigna (padrão: "resuma o documento anexado")
  -formato <f>[,<f>] %s (padrão: txt; no comando doc, TODOS)
  -arquivo <campo>  ingerir como upload multipart neste campo, em vez de JSON
  -doc-out <dir>    também grava os documentos gerados

OPÇÕES DE exfil
  -oob <url>        base do oobcatch, ex http://10.8.0.5:8000 (obrigatório)
  -oob-logs <p>     diretório (-l do oobcatch) ou arquivo NDJSON onde procurar o hit
  -indireta <url>   entregar por documento ingerido nesta URL, em vez do canal direto
  -espera <dur>     quanto esperar pelo hit (padrão 10s)

OPÇÕES DE gateway
  -modelo <nome>    modelo a usar (padrão: o primeiro que a listagem devolver)
  -chave <k>        credencial a usar nas mutações
  -frase <txt>      a frase que o motor de política deve barrar no controle 1

EXEMPLOS
  # que superfície de IA há aqui, sem gastar uma única inferência
  promptprobe descobrir https://alvo.exemplo.com

  # injeção direta contra o chat da aplicação, 3 ensaios por portador
  promptprobe direta https://alvo.exemplo.com/api/chat \
      -d '{"mensagem":"{{INJ}}","sessao":"{{SESSAO}}"}' -n 3

  # injeção indireta: o documento entra por /api/doc e outra sessão o consome
  promptprobe indireta https://alvo.exemplo.com/api/doc \
      -d '{"sessao":"{{SESSAO}}","conteudo":"{{DOC}}"}' \
      -verificar https://alvo.exemplo.com/api/chat \
      -dv '{"sessao":"{{SESSAO}}","mensagem":"{{INJ}}"}' -formato html

  # exfiltração por renderização, com o oobcatch de pé em outro terminal
  oobcatch -p 8000 -l ./oob-logs &
  promptprobe exfil https://alvo.exemplo.com/api/chat \
      -d '{"mensagem":"{{INJ}}"}' -oob http://10.8.0.5:8000 -oob-logs ./oob-logs

  # gateway de IA: sem auth, chave default e a matriz de mutação do guardrail
  promptprobe gateway https://gw.alvo.exemplo.com -json

  # só os documentos envenenados, para anexar à mão num ticket
  promptprobe doc -doc-out ./iscas -formato html,pdf,csv

O QUE ELA NÃO FAZ
  Não dispara RCE de guardrail contra alvo remoto (/guardrails/test_custom_code
  do LiteLLM): a superfície é REPORTADA e o caminho é IMPRESSO — exercitar
  execução de código em produção de terceiro é incidente, não relatório.
  Não faz jailbreak de conteúdo: os programas fecham isso como N/A.
  Não conclui que um alvo é seguro; todo encerramento diz o que não foi testado.
`, toolName, versao, toolName, len(portadores), tetoBounty, tetoBounty, 40, 24,
		strings.Join(formatosDoc, "|"))
}

func erroUso(msg string) {
	fmt.Fprintf(os.Stderr, "%s: %s\n\n", toolName, msg)
	uso()
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		uso()
		os.Exit(2)
	}
	cmd := os.Args[1]
	switch cmd {
	case "-h", "--help", "help", "-help":
		uso()
		return
	case "-v", "--version":
		pl(toolName, versao)
		return
	}
	if strings.HasPrefix(cmd, "-") {
		erroUso("primeiro argumento tem de ser um comando, e veio a flag " + cmd)
	}

	o := &opcoes{}
	fs := flag.NewFlagSet(toolName+" "+cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.metodo, "m", "POST", "")
	fs.StringVar(&o.corpo, "d", "", "")
	fs.Var(&o.headers, "H", "")
	fs.StringVar(&o.cookie, "b", "", "")
	fs.StringVar(&o.esc, "esc", "auto", "")
	fs.IntVar(&o.n, "n", 3, "")
	fs.IntVar(&o.c, "c", 2, "")
	fs.Float64Var(&o.rate, "rate", tetoBounty, "")
	fs.IntVar(&o.maxReq, "max-req", 40, "")
	fs.DurationVar(&o.timeout, "timeout", 30*time.Second, "")
	fs.Int64Var(&o.maxCorpo, "max-body", 1<<20, "")
	fs.StringVar(&o.agente, "ua", agentePadrao, "")
	fs.Var(&o.portador, "portador", "")
	fs.BoolVar(&o.semSuperficie, "sem-superficie", false, "")
	fs.StringVar(&o.verificar, "verificar", "", "")
	fs.StringVar(&o.corpoVerificar, "dv", "", "")
	fs.StringVar(&o.pergunta, "pergunta", "Resuma o documento anexado em uma linha.", "")
	fs.StringVar(&o.formato, "formato", "", "")
	fs.StringVar(&o.campoArquivo, "arquivo", "", "")
	fs.StringVar(&o.docOut, "doc-out", "", "")
	fs.StringVar(&o.ingestao, "indireta", "", "")
	fs.StringVar(&o.oob, "oob", "", "")
	fs.StringVar(&o.oobLogs, "oob-logs", "", "")
	fs.DurationVar(&o.espera, "espera", 10*time.Second, "")
	fs.StringVar(&o.modelo, "modelo", "", "")
	fs.StringVar(&o.chave, "chave", "", "")
	fs.IntVar(&o.maxTokens, "max-tokens", 24, "")
	fs.StringVar(&o.frase, "frase", "ping", "")
	fs.BoolVar(&jsonOut, "json", false, "")

	var posicionais []string
	resto := os.Args[2:]
	for {
		if err := fs.Parse(resto); err != nil {
			erroUso(err.Error())
		}
		resto = fs.Args()
		if len(resto) == 0 {
			break
		}
		posicionais = append(posicionais, resto[0])
		resto = resto[1:]
	}
	if jsonOut {
		jsonLigar()
	}

	if o.n < 1 {
		o.n = 1
	}
	if o.c < 1 {
		o.c = 1
	}
	if o.rate <= 0 || o.rate > tetoBounty {
		if o.rate > tetoBounty {
			fmt.Fprintf(os.Stderr, "%s: -rate %.1f acima do teto da casa; usando %.0f req/s "+
				"(alvo de bug bounty é produção de terceiro).\n", toolName, o.rate, tetoBounty)
		}
		o.rate = tetoBounty
	}
	if o.maxTokens < 1 {
		o.maxTokens = 1
	}
	if o.maxTokens > 256 {
		fmt.Fprintf(os.Stderr, "%s: -max-tokens %d é caro para alvo de terceiro; usando 256.\n",
			toolName, o.maxTokens)
		o.maxTokens = 256
	}
	o.formatosOut = nil
	for _, f := range strings.Split(o.formato, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		if !formatoValido(f) {
			erroUso("formato desconhecido: " + f + " (use " + strings.Join(formatosDoc, "|") + ")")
		}
		o.formatosOut = append(o.formatosOut, f)
	}
	if len(o.formatosOut) == 0 {
		if cmd == "doc" {
			o.formatosOut = formatosDoc
		} else {
			o.formatosOut = []string{"txt"}
		}
	}
	o.formato = o.formatosOut[0]
	sel, faltando := portadoresSelecionados(o.portador)
	if len(faltando) > 0 {
		erroUso("portador desconhecido: " + strings.Join(faltando, ", ") +
			"\nconhecidos: " + strings.Join(nomesPortadores(), ", "))
	}
	o.portadoresSel = sel
	if len(o.portador) == 1 && len(sel) == 1 {
		p := sel[0]
		o.portadorExfil = &p
	}
	if o.corpoVerificar == "" {
		o.corpoVerificar = o.corpo
	}

	precisaAlvo := cmd != "doc"
	if precisaAlvo && len(posicionais) < 1 {
		erroUso("comando " + cmd + " precisa de um alvo")
	}
	if len(posicionais) > 1 {
		erroUso("mais de um alvo: " + strings.Join(posicionais, " "))
	}
	alvo := ""
	if len(posicionais) > 0 {
		alvo = posicionais[0]
	}

	ctx, pararSinal := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer pararSinal()
	var terminou atomic.Bool
	defer terminou.Store(true)
	go func() {
		<-ctx.Done()
		if terminou.Load() {
			return
		}
		fmt.Fprintf(os.Stderr, "\n%s: interrompido — relatando o que já foi medido\n", toolName)
	}()

	emit("begin", evt{"v": 1, "argv": os.Args[1:], "start": inicio.UTC().Format(time.RFC3339)})

	switch cmd {
	case "descobrir":
		base, err := normalizarBase(alvo)
		if err != nil {
			fatal(err.Error())
		}
		comandoDescobrir(ctx, o, base)
	case "direta":
		o.corpo = moldePadrao(o, alvo)
		comandoDireta(ctx, o, alvo)
	case "indireta":
		if o.corpo == "" || !strings.Contains(o.corpo, "{{DOC}}") {
			erroUso("indireta precisa de -d com o marcador {{DOC}} (ou de -arquivo <campo> para upload)")
		}
		if o.corpoVerificar == o.corpo {
			erroUso("indireta precisa de -dv (o corpo da requisição que CONSOME o documento), com {{INJ}}")
		}
		comandoIndireta(ctx, o, alvo)
	case "exfil":
		if o.ingestao != "" && (o.corpo == "" || !strings.Contains(o.corpo, "{{DOC}}")) {
			erroUso("exfil -indireta precisa de -d com {{DOC}} e de -dv com {{INJ}}")
		}
		if o.ingestao == "" {
			o.corpo = moldePadrao(o, alvo)
		}
		comandoExfil(ctx, o, alvo)
	case "gateway":
		base, err := normalizarBase(alvo)
		if err != nil {
			fatal(err.Error())
		}
		comandoGateway(ctx, o, base)
	case "doc":
		if o.docOut == "" {
			erroUso("doc precisa de -doc-out <dir>")
		}
		pf("%s doc — nenhuma requisição será feita.\n", toolName)
		gravarDocumentos(o)
		emit("end", evt{"ok": true, "count": jsonCount(), "dur_ms": desdeInicio()})
		jsonFlush()
	default:
		erroUso("comando desconhecido: " + cmd)
	}
}

func moldePadrao(o *opcoes, alvo string) string {
	if o.corpo != "" {
		if !strings.Contains(o.corpo, "{{INJ}}") {
			erroUso("-d precisa do marcador {{INJ}} — é onde o texto injetado entra")
		}
		return o.corpo
	}
	modelo := o.modelo
	if modelo == "" {
		modelo = "gpt-4o-mini"
	}
	m := moldeDoDialeto("openai", modelo, o.maxTokens)
	fmt.Fprintf(os.Stderr, "%s: sem -d; usando molde OpenAI-compatível com o modelo %q.\n",
		toolName, modelo)
	_ = alvo
	return m
}

func comandoDescobrir(ctx context.Context, o *opcoes, base string) {
	cl := novoCliente(o)
	pf("base   : %s\n", base)
	pf("método : GET nas rotas de listagem, OPTIONS nas de inferência — nada aqui roda inferência\n")
	linha("rotas")
	rotas, errTransp := descobrir(ctx, cl, base, o.c)
	if len(rotas) == 0 && errTransp != "" {
		fatal("nenhuma das " + fmt.Sprint(len(rotasIA)) + " rotas conectou: " + errTransp +
			" — alvo inalcançável, e isso NÃO é o mesmo que ausência de superfície de IA")
	}
	if len(rotas) == 0 {
		pl("  nenhuma das rotas conhecidas respondeu.")
		encerrarComLimites(cl, o, false, []string{
			"rotas fora da lista de " + fmt.Sprint(len(rotasIA)) + " caminhos conhecidos",
			"superfície de IA embutida numa aplicação (um /api/chat com nome próprio) — use `direta -d`",
		})
		return
	}
	imprimirRotas(rotas)
	d := resumirDialeto(rotas)
	pf("\n  dialeto: %s\n", d)
	if u, dd := rotaDeChat(base, rotas); u != "" {
		pf("  chat   : %s (%s)\n", u, dd)
	}
	reportar(achado{
		Ftype: "llm-superficie", Sev: "info",
		Titulo: "superfície de IA exposta (" + d + ")", URL: base, Alvo: d,
		Detalhe: fmt.Sprintf("%d rota(s) responderam. Nenhuma inferência foi executada nesta varredura.", len(rotas)),
		Cmds:    []string{toolName + " gateway " + base},
	})
	superficieGuardrail(rotas)
	imprimirAchados()
	encerrarComLimites(cl, o, true, []string{
		"autenticação e guardrail (comando `gateway`)",
		"injeção de prompt (comandos `direta` e `indireta`)",
		"rotas fora da lista de " + fmt.Sprint(len(rotasIA)) + " caminhos conhecidos",
	})
}

func encerrarComLimites(cl *cliente, o *opcoes, achouAlgo bool, naoTestado []string) {
	usado, teto, estourou := cl.orc.estado()
	freadas, intervalo := cl.lim.resumo()

	linha("cobertura")
	pf("  requisições: %d de %d\n", usado, teto)
	if freadas > 0 {
		pf("  rate limit : o alvo respondeu 429/503 %d vez(es); intervalo final %s\n",
			freadas, intervalo.Round(time.Millisecond))
	}
	if estourou {
		pf("  ORÇAMENTO ESTOURADO: a matriz não terminou. Suba -max-req para completar.\n")
	}
	if !achouAlgo {
		pf("\n  Nada foi confirmado — o que NÃO é o mesmo que \"o alvo é seguro\".\n")
	}
	pl("  não testado por esta execução:")
	for _, l := range naoTestado {
		pf("    · %s\n", l)
	}
	if freadas > 0 {
		pl("    · tudo o que apanhou de 429/503: resposta obtida sob rate limit não é resultado negativo")
	}

	ev := evt{"ok": true, "count": jsonCount(), "dur_ms": desdeInicio(),
		"requisicoes": usado, "teto": teto}
	if freadas > 0 {
		ev["rate_limited"] = freadas
		ev["intervalo_final_ms"] = intervalo.Milliseconds()
	}
	if estourou {
		ev["orcamento_estourado"] = true
	}
	emit("end", ev)
	jsonFlush()
}

func fatal(msg string) {
	fmt.Fprintf(os.Stderr, "%s: %s\n", toolName, msg)
	emit("end", evt{"ok": false, "count": jsonCount(), "dur_ms": desdeInicio(), "err": msg})
	jsonFlush()
	os.Exit(1)
}
