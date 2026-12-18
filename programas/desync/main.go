package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

const toolName = "desync"

type listaFlag []string

func (l *listaFlag) String() string { return strings.Join(*l, ", ") }
func (l *listaFlag) Set(v string) error {
	if v = strings.TrimSpace(v); v != "" {
		*l = append(*l, v)
	}
	return nil
}

type opcoes struct {
	url        string
	headers    listaFlag
	cookie     string
	ua         string
	classesRaw string
	classes    []string
	todasTE    bool
	c          int
	rate       float64
	timeout    time.Duration
	espera     time.Duration
	rodadas    int
	semTempo   bool
	inseguro   bool
	forcaH1    bool
	sequencial bool
	maxCorpo   int
	dump       bool
	bounty     bool
	envenenar  bool
	confirmo   bool
	nControle  int
}

func uso() {
	fmt.Fprint(os.Stderr, `desync — HTTP request smuggling / desync (WSTG-INPV-15, CWE-444)

Mede se o front-end e o back-end do alvo DISCORDAM sobre onde termina o corpo de
uma requisição. A prova é auto-contida: na MESMA conexão TCP, a segunda
requisição da própria ferramenta — um GET limpo — volta com a resposta de
/<nonce de 32 hex sorteado neste processo>. Esse caminho não existia dez
segundos atrás: o alvo não o produziria sozinho.

USO
  desync -u <url> [opções]

O QUE ELA MANDA (e por que net/http fica de fora)
  CL.TE   Content-Length e Transfer-Encoding juntos; o back-end acredita no TE
  TE.CL   os mesmos dois; o front-end acredita no TE e o back-end no CL
  TE.TE   16 ofuscações do Transfer-Encoding (espaço antes do ':', tab,
          "chunked, identity", duplicado, "\rchunked", "xchunked", LF nu, ...)
  CL.0    o back-end não lê corpo naquele caminho; o front-end lê
  0.CL    o front-end ignora o Content-Length; o back-end espera por ele
  h2.cl   downgrade de HTTP/2: content-length menor que o DATA
  h2.te   downgrade de HTTP/2: transfer-encoding: chunked (proibido em h2)
  h2.crlf downgrade de HTTP/2: CR/LF dentro de um VALOR de cabeçalho
  Os três de h2 usam quadros e HPACK escritos à mão (literal sem indexação, sem
  Huffman): nenhum cliente HTTP/2 normal consegue emitir esses bytes.

AS DUAS PROVAS, NESTA ORDEM
  1. TEMPO      indício, NUNCA achado. Só vale contra baseline pareado de N
                rodadas, e é invertido: quem demora nas duas direções é lento.
  2. AUTO-ENVENENAMENTO   o achado. A resposta da requisição #2 é a do prefixo.

CONTROLES QUE PARAM A FERRAMENTA
  a borda fecha a conexão a cada resposta   -> não há fila para dessincronizar
  o GET canônico varia entre rodadas        -> o oráculo diferencial é inválido
  o alvo demora nas DUAS direções           -> é lento, não vulnerável
  o ALPN negociou h2 e a medição foi em 1.1 -> falso negativo, declarado

OPÇÕES
  -u        URL do alvo (obrigatória)
  -H        cabeçalho extra "Chave: valor" (repetível)
  -b        cookie ("a=1; b=2")            -ua  User-Agent
  -var      classes: cl.te,te.cl,cl.0,0.cl,h2.cl,h2.te,h2.crlf (padrão: todas)
  -todas    as 16 ofuscações de Transfer-Encoding (padrão: as 8 curadas)
  -c        sondas simultâneas (padrão 2; cada sonda ocupa um worker do alvo)
  -rate     teto de requisições por segundo (padrão 20; 0 = sem teto)
  -timeout  timeout de conexão e de escrita (padrão 6s)
  -espera   quanto esperar pela resposta da requisição #2 (padrão 5s)
  -rodadas  rodadas do oráculo de tempo (padrão 4)
  -sem-tempo  não rodar o oráculo de tempo
  -controle quantas leituras do GET canônico no controle (padrão 3)
  -seq      mandar a #2 só depois da resposta da #1 (borda sem pipeline)
  -http1    forçar HTTP/1.1 e não testar as classes de downgrade h2
  -k        não validar certificado TLS (padrão true)
  -dump     imprimir os bytes crus de todas as sondas, não só das confirmadas
  -bounty   alvo é produção de terceiro: teto obrigatório e -envenenar recusado
  -json     NDJSON em stdout (ver ../EVENTOS.md)

O FREIO
  O modo padrão é SEGURO: a vítima do prefixo é sempre a requisição seguinte da
  própria ferramenta, na própria conexão, e a conexão é drenada e fechada. Nada
  fica pendurado na fila do alvo.
  -envenenar deixa o prefixo na fila COMPARTILHADA sem completá-lo: a próxima
  requisição a chegar naquela conexão do back-end pode ser de outra pessoa.
  Exige -confirmo, imprime o texto do risco, e é RECUSADO com -bounty.

EXEMPLOS
  # laboratório local, matriz inteira, com os bytes crus na tela
  desync -u http://127.0.0.1:8080/ -dump

  # bug bounty: teto de 20 req/s, sem envenenar fila de ninguém
  desync -u https://alvo.exemplo.com/ -bounty -H "Authorization: Bearer eyJ..."

  # só as classes de downgrade de HTTP/2, que são as que ainda acertam em 2026
  desync -u https://alvo.exemplo.com/ -var h2.cl,h2.te,h2.crlf

  # as 16 ofuscações de Transfer-Encoding, uma por vez, sem oráculo de tempo
  desync -u http://alvo.lab/api -todas -c 1 -sem-tempo

  # NDJSON para o motor
  desync -u http://127.0.0.1:8080/ -json | jq -c 'select(.kind=="finding")'
`)
}

func fatal(msg string) {
	uso()
	fmt.Fprintf(os.Stderr, "\n%s: %s\n", toolName, msg)
	os.Exit(2)
}

func parse(args []string) *opcoes {
	o := &opcoes{}
	fs := flag.NewFlagSet(toolName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = uso
	fs.StringVar(&o.url, "u", "", "")
	fs.Var(&o.headers, "H", "")
	fs.StringVar(&o.cookie, "b", "", "")
	fs.StringVar(&o.ua, "ua", "desync/1 (teste autorizado de smuggling)", "")
	fs.StringVar(&o.classesRaw, "var", "", "")
	fs.BoolVar(&o.todasTE, "todas", false, "")
	fs.IntVar(&o.c, "c", 2, "")
	fs.Float64Var(&o.rate, "rate", 20, "")
	fs.DurationVar(&o.timeout, "timeout", 6*time.Second, "")
	fs.DurationVar(&o.espera, "espera", 5*time.Second, "")
	fs.IntVar(&o.rodadas, "rodadas", 4, "")
	fs.BoolVar(&o.semTempo, "sem-tempo", false, "")
	fs.IntVar(&o.nControle, "controle", 3, "")
	fs.BoolVar(&o.sequencial, "seq", false, "")
	fs.BoolVar(&o.forcaH1, "http1", false, "")
	fs.BoolVar(&o.inseguro, "k", true, "")
	fs.BoolVar(&o.dump, "dump", false, "")
	fs.BoolVar(&o.bounty, "bounty", false, "")
	fs.BoolVar(&o.envenenar, "envenenar", false, "")
	fs.BoolVar(&o.confirmo, "confirmo", false, "")
	fs.IntVar(&o.maxCorpo, "maxcorpo", 64*1024, "")
	fs.BoolVar(&jsonOut, "json", false, "")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			uso()
			os.Exit(0)
		}
		fatal(err.Error())
	}
	if o.url == "" {
		fatal("falta -u")
	}
	if fs.NArg() > 0 {
		fatal("argumento solto: " + fs.Arg(0) + " (a URL vai em -u)")
	}
	if o.rate < 0 {
		fatal("-rate não pode ser negativo")
	}
	if o.c < 1 {
		fatal("-c precisa ser >= 1")
	}
	if o.nControle < 2 {
		fatal("-controle precisa ser >= 2: com uma leitura só não há como saber se o canônico é estável")
	}
	if o.rodadas < 1 {
		o.rodadas = 1
	}
	if o.classesRaw != "" {
		validas := map[string]bool{"cl.te": true, "te.cl": true, "te.te": true,
			"cl.0": true, "0.cl": true, "h2.cl": true, "h2.te": true, "h2.crlf": true}
		for _, c := range strings.Split(o.classesRaw, ",") {
			c = strings.ToLower(strings.TrimSpace(c))
			if c == "" {
				continue
			}
			if !validas[c] {
				fatal("classe desconhecida em -var: " + c)
			}
			if c == "te.te" {
				o.classes = append(o.classes, "cl.te", "te.cl")
				continue
			}
			o.classes = append(o.classes, c)
		}
	}
	if o.bounty {
		if o.envenenar {
			fatal("-envenenar é RECUSADO com -bounty: deixar prefixo na fila compartilhada de\n" +
				"       produção de terceiro atinge usuário real, e isso é violação de escopo,\n" +
				"       não achado. A prova por auto-envenenamento (o padrão) já é suficiente.")
		}
		if o.rate <= 0 || o.rate > 20 {
			o.rate = 20
		}
	}
	if o.envenenar && !o.confirmo {
		fmt.Fprint(os.Stderr, textoRisco)
		fmt.Fprintf(os.Stderr, "\n%s: -envenenar exige -confirmo.\n", toolName)
		os.Exit(2)
	}
	return o
}

const textoRisco = `
================================ RISCO =================================
-envenenar NÃO completa o prefixo com a sua própria requisição. Ele deixa
uma requisição pela metade na conexão que o front-end mantém com o
back-end. A próxima requisição a chegar naquela conexão pode ser de OUTRA
PESSOA — e ela será processada com o seu prefixo colado na frente:
caminho trocado, cabeçalho de autenticação capturado, resposta entregue
para o socket errado.

Em produção de terceiro isto atinge usuário real. É incidente, não
achado, e não há política de bug bounty que o autorize.

O modo padrão (auto-envenenamento) prova a MESMA falha sem tocar em
ninguém: a vítima é a sua própria requisição, no seu próprio socket.
========================================================================
`

func main() {
	o := parse(os.Args[1:])
	if jsonOut {
		jsonW = bufio.NewWriter(os.Stdout)
		jsonEnc = json.NewEncoder(jsonW)
	}
	a, err := parseAlvo(o.url)
	if err != nil {
		fatal("-u: " + err.Error())
	}
	inicio := time.Now()
	emit("begin", evt{"v": 1, "argv": os.Args[1:], "start": inicio.UTC().Format(time.RFC3339),
		"alvo": a.url()})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		fmt.Fprintln(os.Stderr, "\ninterrompido: drenando os sockets abertos e relatando o que já veio")
		cancel()
	}()

	lim := novoLimitador(o.rate)
	vars1 := catalogo(o)
	var varsH2 []varianteH2
	if !o.forcaH1 {
		varsH2 = catalogoH2(o)
	}

	if !jsonOut {
		fmt.Printf("%s — dessincronia de enquadramento (CWE-444)\n", toolName)
		fmt.Printf("alvo   : %s\n", a.url())
		fmt.Printf("matriz : %d variantes HTTP/1.1", len(vars1))
		if len(varsH2) > 0 {
			fmt.Printf(" + %d de downgrade h2", len(varsH2))
		}
		fmt.Printf("\nfreio  : %s · timeout %s · espera %s · %d simultâneas\n\n",
			tetoTexto(o.rate), o.timeout, o.espera, o.c)
	}
	if o.envenenar {
		fmt.Fprint(os.Stderr, textoRisco)
		emit("log", evt{"lvl": "warn", "msg": "-envenenar ligado: prefixo deixado na fila compartilhada"})
	}

	ctrl := medirReusoEEstabilidade(ctx, a, o, lim, o.nControle)
	if !jsonOut {
		fmt.Println("controles")
		fmt.Print(ctrl.texto())
		fmt.Println()
	}
	evCtrl := evt{"reusa": ctrl.Reusa, "respostas": ctrl.Respostas,
		"estavel": ctrl.Estavel, "alpn_h2": ctrl.FalaH2}
	if ctrl.MotivoReuso != "" {
		evCtrl["motivo"] = ctrl.MotivoReuso
	}
	if ctrl.ALPN != "" {
		evCtrl["alpn"] = ctrl.ALPN
	}
	if ctrl.Erro != "" {
		evCtrl["err"] = ctrl.Erro
	}
	emit("controle", evCtrl)
	if ctrl.Erro != "" {
		encerrar(inicio, lim, false, "não consegui falar com o alvo: "+ctrl.Erro, o)
		return
	}
	if !ctrl.Reusa {
		msg := "a borda NÃO reusa a conexão (" + ctrl.MotivoReuso + "): não existe fila de " +
			"respostas para dessincronizar, e nenhuma das variantes teria onde acontecer"
		if !jsonOut {
			fmt.Println("PARADO: " + msg)
		}
		emit("finding", evt{"ftype": "desync-borda-fecha", "sev": "info",
			"title": "a borda fecha a conexão a cada resposta", "detail": msg, "url": a.url()})
		encerrar(inicio, lim, true, "", o)
		return
	}
	if av := ctrl.avisoALPN(o); av != "" {
		fmt.Fprintf(os.Stderr, "%s: %s\n", toolName, av)
		emit("log", evt{"lvl": "warn", "msg": av})
	}

	achados := rodarSondas(ctx, a, o, lim, ctrl, vars1, varsH2)

	confirmados, indicios, defendidos := 0, 0, 0
	for _, ac := range achados {
		switch ac.Veredito {
		case "confirmado":
			confirmados++
		case "indicio":
			indicios++
		case "defendido":
			defendidos++
		}
	}

	if !jsonOut {
		fmt.Println("variantes")
		for _, ac := range achados {
			fmt.Println("  " + linhaVariante(ac))
		}
		fmt.Println()
	}
	for _, ac := range achados {
		ev := evt{"variante": ac.Variante, "classe": string(ac.Classe),
			"veredito": ac.Veredito, "ms": ac.Dur.Milliseconds(), "mesmo_socket": ac.MesmoFio}
		if ac.Forma != "" {
			ev["forma"] = ac.Forma
		}
		if ac.Env != nil {
			ev["status_1"] = ac.Env.Status
		}
		if ac.Canon != nil {
			ev["status_2"] = ac.Canon.Status
		}
		if ac.Erro != "" {
			ev["err"] = ac.Erro
		}
		if ac.Prova != "" {
			ev["prova"] = ac.Prova
		}
		emit("variante", ev)
	}

	if !jsonOut {
		for _, ac := range achados {
			if ac.Veredito == "confirmado" || ac.Veredito == "indicio" || o.dump {
				fmt.Print(evidencia(a, ac))
			}
		}
	}

	for _, ac := range achados {
		switch ac.Veredito {
		case "confirmado":
			emit("finding", evt{"ftype": "desync-confirmado", "sev": "crit",
				"title":  "HTTP request smuggling confirmado por auto-envenenamento (" + ac.Variante + ")",
				"detail": ac.Prova, "url": a.url(), "alvo": ac.Variante,
				"cmds": []string{comandoRepetir(o, ac)}})
		case "indicio":
			emit("finding", evt{"ftype": "desync-indicio", "sev": "med",
				"title":  "indício de dessincronia (" + ac.Variante + ")",
				"detail": ac.Prova + " — NÃO é prova: nenhum nonce voltou. Repita com -seq e -c 1.",
				"url":    a.url(), "alvo": ac.Variante, "cmds": []string{comandoRepetir(o, ac)}})
		}
	}

	var mt *medidaTempo
	switch {
	case o.semTempo:
	case confirmados > 0:
		if !jsonOut {
			fmt.Println("oráculo de tempo: PULADO — a dessincronia já está confirmada por prova\n" +
				"                  literal, e pendurar worker do alvo sem necessidade é custo dele.")
		}
	default:
		mt = oraculoTempo(ctx, a, o, lim)
		if !jsonOut {
			fmt.Printf("oráculo de tempo (indício, nunca achado)\n  %s\n  %s\n\n",
				mt.Vered, mt.Detalhe)
		}
		emit("tempo", evt{"veredito": mt.Vered, "detalhe": mt.Detalhe,
			"base_ms": mediana(mt.Base).Milliseconds(),
			"clte_ms": mediana(mt.CLTE).Milliseconds(),
			"tecl_ms": mediana(mt.TECL).Milliseconds()})
		if strings.HasPrefix(mt.Vered, "indicio") {
			emit("finding", evt{"ftype": "desync-tempo-indicio", "sev": "low",
				"title": "o back-end pendura numa direção só (" + mt.Vered + ")",
				"detail": mt.Detalhe + " — isto é INDÍCIO. O achado é o auto-envenenamento, " +
					"que nesta execução não produziu nonce de volta.",
				"url": a.url(), "alvo": strings.TrimPrefix(mt.Vered, "indicio-")})
		}
	}

	if o.envenenar && ctx.Err() == nil {
		envenenarFila(ctx, a, o, lim, vars1)
	}

	if !jsonOut {
		fmt.Print(fechamento(o, ctrl, achados, mt, confirmados, indicios, defendidos, varsH2))
	}
	encerrar(inicio, lim, true, "", o)
}

func rodarSondas(ctx context.Context, a *alvo, o *opcoes, lim *limitador, ctrl *controles,
	vars1 []variante, varsH2 []varianteH2) []*achado {
	total := len(vars1) + len(varsH2)
	out := make([]*achado, total)
	tarefas := make(chan int, total)
	for i := 0; i < total; i++ {
		tarefas <- i
	}
	close(tarefas)
	var wg sync.WaitGroup
	for w := 0; w < min(o.c, max(total, 1)); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range tarefas {
				if ctx.Err() != nil {
					out[i] = &achado{Variante: nomeDe(i, vars1, varsH2), Veredito: "erro",
						Erro: "interrompido antes de rodar"}
					continue
				}
				if i < len(vars1) {
					out[i] = sondar(ctx, a, o, lim, ctrl, vars1[i])
				} else {
					out[i] = sondarDowngrade(ctx, a, o, lim, ctrl, varsH2[i-len(vars1)])
				}
				fmt.Fprintf(os.Stderr, "\r%s: %s … %-24s", toolName, out[i].Veredito, out[i].Variante)
			}
		}()
	}
	wg.Wait()
	fmt.Fprint(os.Stderr, "\r\033[K")
	return out
}

func nomeDe(i int, vars1 []variante, varsH2 []varianteH2) string {
	if i < len(vars1) {
		return vars1[i].Nome
	}
	return varsH2[i-len(vars1)].Nome
}

func envenenarFila(ctx context.Context, a *alvo, o *opcoes, lim *limitador, vars []variante) {
	for _, v := range vars {
		if v.Classe != clTE && v.Classe != teCL {
			continue
		}
		nonce := novoNonce()
		if err := lim.esperar(ctx); err != nil {
			return
		}
		cx, err := discar(ctx, a, o, []string{"http/1.1"})
		if err != nil {
			continue
		}
		if err := cx.escrever(v.Sonda(a, o, nonce), o.timeout); err != nil {
			cx.fechar()
			continue
		}
		r1, _ := cx.ler(o.timeout, o.maxCorpo, false)
		r2, _ := cx.ler(o.espera, o.maxCorpo, false)
		cx.fechar()
		if r2 != nil {
			fmt.Printf("envenenar %-28s resposta EXTRA sem requisição nossa: %s\n", v.Nome, r2.resumo())
			emit("finding", evt{"ftype": "desync-fila-envenenada", "sev": "crit",
				"title": "prefixo aceito pela fila compartilhada (" + v.Nome + ")",
				"detail": "uma segunda resposta chegou sem que uma segunda requisição fosse enviada: " +
					"o prefixo foi completado por tráfego que não é nosso. " + r2.resumo(),
				"url": a.url(), "alvo": v.Nome})
			return
		}
		_ = r1
	}
	fmt.Println("envenenar: nenhuma resposta chegou sem requisição nossa dentro de -espera")
}

func linhaVariante(ac *achado) string {
	rot := map[string]string{"confirmado": "CONFIRMADO", "indicio": "indício   ",
		"defendido": "defendido ", "nada": "nada      ", "erro": "erro      "}[ac.Veredito]
	det := ""
	switch {
	case ac.Erro != "":
		det = ac.Erro
	case ac.Env != nil && ac.Canon != nil:
		det = fmt.Sprintf("#1 %d · #2 %d (%d bytes)", ac.Env.Status, ac.Canon.Status, len(ac.Canon.Corpo))
	case ac.Env != nil:
		det = fmt.Sprintf("#1 %d · #2 sem resposta", ac.Env.Status)
	default:
		det = "#1 sem resposta"
	}
	return fmt.Sprintf("%-30s %s  %s", ac.Variante, rot, det)
}

func evidencia(a *alvo, ac *achado) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n──────── %s — %s\n", ac.Variante, strings.ToUpper(ac.Veredito))
	if ac.Por != "" {
		fmt.Fprintf(&b, "mecanismo : %s\n", ac.Por)
	}
	if ac.Prova != "" {
		fmt.Fprintf(&b, "prova     : %s\n", ac.Prova)
	}
	fmt.Fprintf(&b, "nonce     : %s (sorteado neste processo; nenhum alvo o produz sozinho)\n", ac.Nonce)
	if ac.Local != "" {
		fmt.Fprintf(&b, "socket    : %s — as duas requisições saíram da MESMA porta local", ac.Local)
		if ac.MesmoFio {
			fmt.Fprintf(&b, ",\n            zero reconexão: é o socket nº %d aberto por este processo antes "+
				"das duas requisições e ainda\n            o mesmo, com a mesma porta local, depois das duas respostas\n", ac.Seq)
		} else {
			b.WriteString(" (houve reconexão: a prova de socket único NÃO vale)\n")
		}
	}
	if ac.Ctrl != nil {
		fmt.Fprintf(&b, "controle+ : /%s numa conexão limpa → %s\n", ac.Nonce, ac.Ctrl.resumo())
	}
	if len(ac.Req1) > 0 {
		fmt.Fprintf(&b, "\n--- requisição #1 (a que carrega o prefixo) ---\n%s", visivel(ac.Req1))
	}
	if len(ac.Req2) > 0 {
		fmt.Fprintf(&b, "\n--- requisição #2 (um GET limpo: a vítima somos nós) ---\n%s", visivel(ac.Req2))
	}
	if ac.Env != nil {
		fmt.Fprintf(&b, "\n--- resposta #1 ---\n%s", visivel(cabeca(ac.Env.Bruto, ac.Env, 900)))
	}
	if ac.Canon != nil {
		fmt.Fprintf(&b, "\n--- resposta #2 ---\n%s", visivel(cabeca(ac.Canon.Bruto, ac.Canon, 900)))
	} else {
		b.WriteString("\n--- resposta #2 ---\n(nenhum byte chegou dentro de -espera)\n")
	}
	if ac.Extra != nil {
		fmt.Fprintf(&b, "\n--- resposta EXTRA que sobrou na fila ---\n%s", visivel(cabeca(ac.Extra.Bruto, ac.Extra, 600)))
	}
	b.WriteString("\n")
	return b.String()
}

func cabeca(bruto []byte, r *resposta, max int) []byte {
	if r != nil && r.Enquadr == "h2-data" {
		h := []byte(fmt.Sprintf("HTTP/2 %d\n", r.Status))
		for _, kv := range r.Cab {
			h = append(h, []byte(kv[0]+": "+kv[1]+"\n")...)
		}
		h = append(h, '\n')
		bruto = append(h, r.Corpo...)
	}
	if len(bruto) <= max {
		return bruto
	}
	return append(append([]byte(nil), bruto[:max]...), []byte("\n… (corte)\n")...)
}

func visivel(b []byte) string {
	var s strings.Builder
	for _, c := range b {
		switch {
		case c == '\r':
			s.WriteString("\\r")
		case c == '\n':
			s.WriteString("\\n\n")
		case c == '\t':
			s.WriteString("\\t")
		case c < 32 || c == 127:
			fmt.Fprintf(&s, "\\x%02x", c)
		default:
			s.WriteByte(c)
		}
	}
	if !strings.HasSuffix(s.String(), "\n") {
		s.WriteString("\n")
	}
	return s.String()
}

func comandoRepetir(o *opcoes, ac *achado) string {
	var b strings.Builder
	fmt.Fprintf(&b, "desync -u %s -var %s -c 1 -dump", o.url, ac.Classe)
	for _, h := range o.headers {
		fmt.Fprintf(&b, " -H %q", h)
	}
	if o.cookie != "" {
		fmt.Fprintf(&b, " -b %q", o.cookie)
	}
	if o.bounty {
		b.WriteString(" -bounty")
	}
	return b.String()
}

func tetoTexto(rate float64) string {
	if rate <= 0 {
		return "sem teto de req/s (-rate 0)"
	}
	return fmt.Sprintf("no máximo %g req/s", rate)
}

func fechamento(o *opcoes, c *controles, achados []*achado, mt *medidaTempo,
	conf, ind, def int, varsH2 []varianteH2) string {
	var b strings.Builder
	fmt.Fprintf(&b, "resumo : %d confirmadas · %d indícios · %d recusadas pela borda · %d variantes\n\n",
		conf, ind, def, len(achados))
	b.WriteString("o que NÃO foi testado nesta execução\n")
	nao := []string{}
	if o.forcaH1 {
		nao = append(nao, "as classes de downgrade de HTTP/2 (-http1): se o alvo dessincroniza só no "+
			"downgrade, este resultado é falso negativo")
	} else if len(varsH2) == 0 {
		nao = append(nao, "as classes de downgrade de HTTP/2 (não selecionadas em -var)")
	}
	if !o.todasTE {
		nao = append(nao, "8 das 16 ofuscações de Transfer-Encoding (-todas roda a matriz inteira)")
	}
	if o.semTempo {
		nao = append(nao, "o oráculo de tempo (-sem-tempo)")
	} else if mt != nil && mt.Vered == "invalido" {
		nao = append(nao, "o oráculo de tempo não deu veredito: "+mt.Detalhe)
	}
	if !c.Estavel {
		nao = append(nao, "o oráculo diferencial: o GET canônico varia entre leituras, então só a prova "+
			"literal do nonce valeu — variante que dessincronize sem ecoar o caminho passou batido")
	}
	if !o.envenenar {
		nao = append(nao, "a captura de requisição de TERCEIRO: por desenho, a vítima aqui é sempre a "+
			"própria requisição da ferramenta (é isso que torna o teste seguro em produção)")
	}
	nao = append(nao, "HTTP/3 e QUIC: não há transporte para eles na biblioteca padrão do Go, "+
		"e alvo que só fala h3 fica sem medição")
	for _, s := range nao {
		fmt.Fprintf(&b, "  - %s\n", s)
	}
	if conf == 0 {
		b.WriteString("\nnenhuma variante confirmada NÃO é o mesmo que \"o alvo está seguro\": é o mesmo que\n" +
			"\"estas variantes, nesta janela, com este ritmo, não produziram prova\".\n")
	}
	return b.String()
}

func encerrar(inicio time.Time, lim *limitador, ok bool, erro string, o *opcoes) {
	freadas, intervalo := lim.resumo()
	ev := evt{"ok": ok, "count": jsonCount(), "dur_ms": time.Since(inicio).Milliseconds()}
	if erro != "" {
		ev["err"] = erro
		if !jsonOut {
			fmt.Fprintf(os.Stderr, "%s: %s\n", toolName, erro)
		}
	}
	if freadas > 0 {
		ev["rate_limited"] = freadas
		ev["intervalo_final_ms"] = intervalo.Milliseconds()
		if !jsonOut {
			fmt.Printf("\nATENÇÃO: o alvo freou %d respostas (429/503). Resposta freada não vale\n"+
				"         como \"não vulnerável\" — a cobertura desta execução está incompleta.\n", freadas)
		}
	}
	emit("end", ev)
	if jsonW != nil {
		jsonW.Flush()
	}
	if !ok {
		os.Exit(1)
	}
}
