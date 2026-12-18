package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	toolName = "cachepoison"
	versao   = "1.0"
	rateTeto = 20
)

type opcoes struct {
	url               string
	modo              string
	hdrs              string
	buster            string
	reads             int
	pin               string
	cookie            string
	marca             string
	marcaSensivel     bool
	oob               string
	oobHost           string
	oobLog            string
	reset             string
	conta             string
	wait              time.Duration
	rate              int
	c                 int
	raw               bool
	verbose           bool
	permitirChaveReal bool
	timeout           time.Duration
	inseguro          bool
	maxBody           int
	ua                string
}

type cobertura struct {
	HdrsTotal        int
	HdrsTestados     int
	HdrsDerrubados   int
	IPsResolvidos    int
	IPsLidos         int
	RateLimited      int
	MotivoParada     string
	VariantesPuladas int
	IntervaloMaxMs   int
}

type achado struct {
	Ftype, Sev, Titulo, Detalhe, Alvo string
	Cmds                              []string
}

type app struct {
	o       *opcoes
	alvoCal string
	cli     *cliente
	ips     []string
	cal     *calibragem
	cob     cobertura
	inicio  time.Time

	mu            sync.Mutex
	busters       []string
	nonces        []string
	achados       []achado
	ipsVistos     map[string]bool
	ultimasLimpas []*resposta

	baseSig         string
	baseStatus      int
	pararTudo       bool
	leituraImediata bool
}

func main() {
	o := &opcoes{}
	flag.StringVar(&o.url, "u", "", "URL alvo (obrigatória); é a versão SEM buster dela que a limpeza final confere")
	flag.StringVar(&o.modo, "mode", "auto", "auto|cache|headers|cloak|deception|host")
	flag.StringVar(&o.hdrs, "hdrs", "", "arquivo com o catálogo de cabeçalhos (um por linha, # comenta); sem a flag, o catálogo interno")
	flag.StringVar(&o.buster, "buster", "auto", "onde entra o cache-buster: query|path|both|auto")
	flag.IntVar(&o.reads, "reads", 3, "quantas leituras limpas, de conexões TCP distintas e uma por IP resolvido")
	flag.StringVar(&o.pin, "pin", "", "prega sonda e verificação no mesmo nó de borda (IP); Host e SNI preservados")
	flag.StringVar(&o.cookie, "b", "", "cookie da SESSÃO DO PRÓPRIO TESTADOR (só em -mode deception)")
	flag.StringVar(&o.marca, "marca", "", "string que só aparece no SEU conteúdo autenticado (obrigatória em deception)")
	flag.BoolVar(&o.marcaSensivel, "marca-sensivel", false, "a marca é PII/token: promove o achado de deception para crit")
	flag.StringVar(&o.oob, "oob", "", "base do oobcatch, ex http://10.8.0.7:8000 (modo host)")
	flag.StringVar(&o.oobLog, "ooblog", "./oob-logs", "diretório de log do oobcatch, onde o hit é procurado")
	flag.StringVar(&o.reset, "reset", "", "caminho do fluxo de esqueci-a-senha; exige -conta")
	flag.StringVar(&o.conta, "conta", "", "e-mail da SUA caixa de teste; exige -reset")
	flag.DurationVar(&o.wait, "wait", 120*time.Second, "quanto esperar por um hit no oobcatch")
	flag.IntVar(&o.rate, "rate", 10, "teto de requisições por segundo (máximo 20)")
	flag.IntVar(&o.c, "c", 4, "concorrência do worker pool nas fases paralelizáveis")
	flag.BoolVar(&o.raw, "raw", false, "camada de request-line crua (Host duplicado, cabeçalho sem valor, URI absoluta, dobra); ligada por padrão em -mode host")
	flag.BoolVar(&o.permitirChaveReal, "permitir-chave-real", false, "AUTORIZA sondar sem isolamento por buster — atinge USUÁRIO REAL; só com autorização escrita do programa")
	flag.DurationVar(&o.timeout, "timeout", 15*time.Second, "timeout por requisição")
	flag.BoolVar(&o.inseguro, "k", true, "não validar certificado TLS")
	flag.IntVar(&o.maxBody, "max-body", 512*1024, "bytes de corpo lidos por resposta")
	flag.StringVar(&o.ua, "ua", "cachepoison/"+versao+" (teste autorizado de cache)", "User-Agent, constante entre sonda e leitura limpa (mexer nele quebra o alinhamento de Vary)")
	flag.BoolVar(&o.verbose, "v", false, "lista cada sonda, o buster, o estado de cache lido e a decisão da bissecção")
	flag.BoolVar(&jsonOut, "json", false, "emitir NDJSON de ../EVENTOS.md em stdout (a saída legível some do stdout; progresso vai para o stderr)")
	flag.Usage = uso
	flag.Parse()

	if o.url == "" {
		uso()
		fmt.Fprintln(os.Stderr, "\nerro: -u é obrigatória.")
		os.Exit(2)
	}
	u, err := url.Parse(o.url)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		uso()
		fmt.Fprintf(os.Stderr, "\nerro: -u precisa ser uma URL http(s) completa (recebi %q).\n", o.url)
		os.Exit(2)
	}
	switch o.modo {
	case "auto", "cache", "headers", "cloak", "deception", "host":
	default:
		uso()
		fmt.Fprintf(os.Stderr, "\nerro: -mode %q não existe.\n", o.modo)
		os.Exit(2)
	}
	switch o.buster {
	case "auto", "query", "path", "both":
	default:
		uso()
		fmt.Fprintf(os.Stderr, "\nerro: -buster %q não existe.\n", o.buster)
		os.Exit(2)
	}
	if o.rate > rateTeto {
		fmt.Fprintf(os.Stderr, `erro: -rate %d acima do teto.

  O teto é %d req/s e ele NÃO é ajustado em silêncio. O alvo desta ferramenta é
  produção de terceiro: uma varredura de cache que anda rápido demais deixa de
  ser teste e vira indisponibilidade, e a política do modo bounty proíbe isso.
  Rode com -rate %d (padrão 10).
`, o.rate, rateTeto, rateTeto)
		os.Exit(2)
	}
	if o.rate < 1 {
		o.rate = 1
	}
	if (o.reset == "") != (o.conta == "") {
		uso()
		fmt.Fprintln(os.Stderr, "\nerro: -reset e -conta andam juntos ou nenhum dos dois (um reset é e-mail real disparado por serviço de terceiro).")
		os.Exit(2)
	}
	if o.reads < 1 {
		o.reads = 1
	}
	if o.c < 1 {
		o.c = 1
	}
	if o.modo == "host" {
		o.raw = true
	}
	if o.oob != "" {
		ou, err := url.Parse(o.oob)
		if err != nil || ou.Host == "" {
			fmt.Fprintf(os.Stderr, "erro: -oob precisa ser uma base http completa (recebi %q).\n", o.oob)
			os.Exit(2)
		}
		o.oobHost = ou.Host
	}
	if jsonOut {
		jsonW = bufio.NewWriter(os.Stdout)
		jsonEnc = json.NewEncoder(jsonW)
	}

	a := &app{o: o, inicio: time.Now(), ipsVistos: map[string]bool{}}
	a.cli = novoCliente(o.rate, o.timeout, o.inseguro, o.maxBody, o.ua)

	emit("begin", evt{"v": 1, "argv": os.Args[1:], "start": a.inicio.UTC().Format(time.RFC3339)})

	ctx, cancelar := context.WithCancel(context.Background())
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		fmt.Fprintln(os.Stderr, "\ninterrompido: encerrando a fase corrente e relatando o que já foi medido")
		a.cob.MotivoParada = "interrompido pelo operador (Ctrl+C)"
		cancelar()
	}()
	defer cancelar()

	a.cabecalho()
	a.ips = resolver(ctx, u.Host)
	a.cob.IPsResolvidos = len(a.ips)
	a.prog(fmt.Sprintf("%s resolve para %d endereço(s): %s", semPorta(u.Host), len(a.ips), fmtIPs(a.ips)))

	a.rodar(ctx)
	a.relatorio()
	a.fim(true, "")
}

func (a *app) rodar(ctx context.Context) {
	o := a.o
	a.alvoCal = o.url
	if o.modo == "deception" {
		a.alvoCal = raizDe(o.url)
		if a.alvoCal != o.url {
			a.prog("controle 1 será medido em " + a.alvoCal + ": a página autenticada não é cacheável para anônimo por definição")
		}
	}
	if o.modo == "host" {
		a.varrerHost(ctx)
		return
	}

	a.prog("controle 1: existe cache alcançável por conexão NOVA, e o buster separa entradas?")
	a.cal = a.calibrar(ctx)
	if !a.cal.TemCache {
		if a.cal.Fatal != "" {
			a.aviso("sem uma leitura de referência não existe medição nenhuma: isto é falha de ACESSO " +
				"ao alvo, não resultado sobre o alvo — confira o nome, a rota, o -pin e o proxy")
			a.fatal(a.cal.Fatal)
		}
		a.cob.MotivoParada = a.cal.Motivo
		a.finding("cache-ausente", "info", "não há cache alcançável nesta URL",
			a.cal.Motivo+". Não há o que envenenar: a varredura de entrada não-chaveada foi SUSPENSA, "+
				"não executada com resultado negativo. Isto é fato sobre a medição, não sobre a segurança do alvo.",
			o.url, nil)
		return
	}
	a.prog(fmt.Sprintf("controle 1 OK: cache confirmado (%s), buster em %s, corpo %s",
		naoVazio(a.cal.Fonte, "sinal de borda"), a.cal.ModoBuster, estavelTxt(a.cal.EstavelOrigem)))
	if len(a.cal.Vary) > 0 {
		a.prog("Vary declarado: " + strings.Join(a.cal.Vary, ", ") + " — a leitura limpa é alinhada a esses valores")
	}
	if o.modo == "cache" {
		return
	}

	bref := a.novoBuster()
	uref := a.comBuster(o.url, a.cal.ModoBuster, bref)
	if r, _, err := a.limpa(ctx, uref, o.pin, "antes"); err == nil {
		a.baseSig = normalizar(r.Corpo, bref)
		a.baseStatus = r.Status
	}

	if o.modo == "deception" {
		a.varrerDeception(ctx)
		a.limpezaFinal(ctx)
		return
	}

	podeVarrer := true
	if a.controle2(ctx) {
		a.prog("controle 2 OK: cabeçalho inexistente não é ecoado")
	} else {
		podeVarrer = false
		a.cob.MotivoParada = "controle 2: o alvo ecoa cabeçalho arbitrário, o oráculo mediria o eco"
	}
	if podeVarrer {
		ok, inconc := a.controle3(ctx)
		switch {
		case !ok:
			podeVarrer = false
			a.cob.MotivoParada = "controle 3: entrada de cache compartilhada — a medição seria cruzada"
		case inconc:
			a.prog("controle 3 inconclusivo (documentado no relatório)")
		default:
			a.prog("controle 3 OK: entrada sabidamente NA chave não persiste")
		}
	}

	if podeVarrer {
		if o.modo == "auto" || o.modo == "headers" {
			a.varrerHeaders(ctx)
		}
		if !a.pararTudo && (o.modo == "auto" || o.modo == "cloak") {
			a.varrerCloak(ctx)
		}
	} else {
		a.prog("varredura de entrada não-chaveada SUSPENSA: " + a.cob.MotivoParada)
	}
	a.limpezaFinal(ctx)
}

func estavelTxt(b bool) string {
	if b {
		return "estável entre duas entradas independentes"
	}
	return "INSTÁVEL entre duas entradas independentes — a origem muda o corpo sozinha, " +
		"então diferença de conteúdo não é sinal: só reflexão do nonce conta"
}

func (a *app) hexAleatorio(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (a *app) novoBuster() string {
	s := a.hexAleatorio(6)
	a.mu.Lock()
	a.busters = append(a.busters, s)
	a.mu.Unlock()
	return s
}

func (a *app) novoNonce() string {
	s := "hcp-" + a.hexAleatorio(6)
	a.mu.Lock()
	a.nonces = append(a.nonces, s)
	a.mu.Unlock()
	return s
}

func (a *app) comBuster(base, modo, buster string) string {
	u, err := url.Parse(base)
	if err != nil {
		return base
	}
	if modo == "path" || modo == "both" {
		p := u.EscapedPath()
		if p == "" {
			p = "/"
		}
		switch {
		case p == "/":
			p = "/;hcp=" + buster
		case strings.HasSuffix(p, "/"):
			p = strings.TrimSuffix(p, "/") + ";hcp=" + buster + "/"
		default:
			p = p + ";hcp=" + buster
		}
		u.Path = ""
		u.RawPath = ""
		q := u.RawQuery
		u.RawQuery = ""
		s := u.String() + p
		if q != "" {
			s += "?" + q
		}
		if modo == "both" {
			return juntarParamCru(s, "hcp", buster)
		}
		return s
	}
	return juntarParamCru(base, "hcp", buster)
}

func (a *app) marcarIP(ip string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.ipsVistos[ip] {
		a.ipsVistos[ip] = true
		a.cob.IPsLidos++
	}
}

func (a *app) cabecalho() {
	if jsonOut {
		return
	}
	fmt.Printf("cachepoison %s\n", versao)
	fmt.Printf("alvo   : %s\n", a.o.url)
	fmt.Printf("modo   : %s · %d req/s · %d leitura(s) limpa(s) por sonda\n", a.o.modo, a.o.rate, a.o.reads)
	fmt.Printf("freio  : toda sonda leva cache-buster ?hcp=<hex>; a entrada envenenada só é alcançável por esta execução\n\n")
}

func (a *app) prog(m string) {
	fmt.Fprintf(os.Stderr, "· %s\n", m)
	emit("log", evt{"lvl": "info", "msg": m})
}

func (a *app) aviso(m string) {
	fmt.Fprintf(os.Stderr, "aviso: %s\n", m)
	emit("log", evt{"lvl": "warn", "msg": m})
}

func (a *app) riscoChaveReal(motivo string) {
	m := "-permitir-chave-real ATIVO: " + motivo + ". A entrada criada a partir daqui é alcançável " +
		"por QUALQUER pessoa que peça a mesma URL — usuário real recebe a resposta que esta execução guardou. " +
		"Isto só é aceitável com autorização escrita do programa, em janela combinada, e a expiração da entrada " +
		"é responsabilidade sua: a ferramenta NÃO purga cache."
	fmt.Fprintf(os.Stderr, "\n*** RISCO ***\n%s\n\n", quebrar(m, 76, ""))
	emit("log", evt{"lvl": "warn", "msg": m})
}

func (a *app) fatal(m string) {
	fmt.Fprintf(os.Stderr, "erro: %s\n", m)
	emit("log", evt{"lvl": "error", "msg": m})
	a.fim(false, m)
}

func (a *app) fim(ok bool, err string) {
	a.cob.RateLimited += int(a.cli.rateLimit.Load())
	nt := evt{
		"hdrs_total":          a.cob.HdrsTotal,
		"hdrs_testados":       a.cob.HdrsTestados,
		"hdrs_derrubados_431": a.cob.HdrsDerrubados,
		"ips_resolvidos":      a.cob.IPsResolvidos,
		"ips_lidos":           a.cob.IPsLidos,
		"rate_limited":        a.cob.RateLimited,
	}
	if a.cob.MotivoParada != "" {
		nt["motivo_parada"] = a.cob.MotivoParada
	}
	a.mu.Lock()
	entradas := len(a.busters)
	a.mu.Unlock()
	nt["entradas_buster_max"] = entradas
	if a.cob.IntervaloMaxMs > 0 {
		nt["intervalo_max_ms"] = a.cob.IntervaloMaxMs
	}
	if a.cal != nil && a.cal.TTLOK {
		nt["ttl_s"] = a.cal.TTL
	}
	if a.cal != nil && a.cal.TTLObs != 0 {
		nt["ttl_obs_2s"] = a.cal.TTLObs
	}
	if a.cal != nil && a.cal.TTLExpirou {
		nt["entrada_expirou_em_2s"] = true
	}
	e := evt{"ok": ok, "count": jsonCount(), "dur_ms": int(time.Since(a.inicio).Milliseconds()),
		"reqs": a.cli.reqs.Load(), "nao_testado": nt}
	if err != "" {
		e["err"] = err
	}
	emit("end", e)
	if jsonW != nil {
		jsonW.Flush()
	}
	if !ok {
		os.Exit(1)
	}
}

func (a *app) finding(ftype, sev, titulo, detalhe, alvo string, cmds []string) {
	a.mu.Lock()
	a.achados = append(a.achados, achado{ftype, sev, titulo, detalhe, alvo, cmds})
	a.mu.Unlock()
	e := evt{"ftype": ftype, "sev": sev, "title": titulo, "detail": detalhe}
	if alvo != "" {
		e["alvo"] = alvo
		e["url"] = alvo
	}
	if len(cmds) > 0 {
		e["cmds"] = cmds
	}
	emit("finding", e)
	if !jsonOut {
		fmt.Printf("\n[%s] %s\n  %s\n", strings.ToUpper(sev), titulo, quebrar(detalhe, 76, "  "))
		if alvo != "" {
			fmt.Printf("  alvo: %s\n", alvo)
		}
		for _, c := range cmds {
			fmt.Printf("  $ %s\n", c)
		}
	}
}

func quebrar(s string, larg int, pref string) string {
	campos := strings.Fields(s)
	var linhas []string
	cur := ""
	for _, w := range campos {
		if cur == "" {
			cur = w
			continue
		}
		if len(cur)+1+len(w) > larg {
			linhas = append(linhas, cur)
			cur = w
			continue
		}
		cur += " " + w
	}
	if cur != "" {
		linhas = append(linhas, cur)
	}
	return strings.Join(linhas, "\n"+pref)
}

func (a *app) relatorio() {
	if jsonOut {
		return
	}
	fmt.Printf("\n———————————————————————————————————————————————————————————————\n")
	graves := 0
	for _, f := range a.achados {
		if f.Sev != "info" {
			graves++
		}
	}
	if graves == 0 {
		fmt.Printf("nenhum envenenamento comprovado nesta execução.\n")
	} else {
		fmt.Printf("%d achado(s) com severidade acima de info.\n", graves)
	}
	fmt.Printf("\ntráfego       : %d requisições em %s, teto de %d req/s\n",
		a.cli.reqs.Load(), fmtDur(time.Since(a.inicio)), a.o.rate)
	fmt.Printf("\nO QUE NÃO FOI TESTADO (ausência de teste não é ausência de vulnerabilidade)\n")
	if a.cob.HdrsTotal > 0 {
		fmt.Printf("  cabeçalhos    : %d testados de %d do catálogo", a.cob.HdrsTestados, a.cob.HdrsTotal)
		if a.cob.HdrsDerrubados > 0 {
			fmt.Printf("; %d derrubados por 400/431 mesmo sozinhos", a.cob.HdrsDerrubados)
		}
		fmt.Println()
	} else {
		fmt.Printf("  cabeçalhos    : catálogo não foi executado\n")
	}
	if a.cob.IPsResolvidos > 1 {
		fmt.Printf("  nós de borda  : o nome resolve para %d endereços; a leitura limpa cobriu %d — a entrada\n"+
			"                  envenenada pode estar nos outros %d, e este negativo é PARCIAL\n",
			a.cob.IPsResolvidos, a.cob.IPsLidos, max(0, a.cob.IPsResolvidos-a.cob.IPsLidos))
	} else {
		fmt.Printf("  nós de borda  : %d endereço resolvido, %d lido\n", a.cob.IPsResolvidos, a.cob.IPsLidos)
	}
	rl := a.cob.RateLimited + int(a.cli.rateLimit.Load())
	if rl > 0 {
		fmt.Printf("  rate limit    : %d resposta(s) 429/503 — isso é AUSÊNCIA DE TESTE, não ausência de bug\n", rl)
	}
	if a.cal != nil && a.cal.PorConexao {
		fmt.Printf("  alcance       : o HIT só apareceu na MESMA conexão TCP; toda leitura limpa pode ter batido\n" +
			"                  noutro nó, e um negativo aqui não vale nada (use -pin ou aumente -reads)\n")
	}
	if a.o.modo != "deception" {
		fmt.Printf("  deception     : não executada (exige -mode deception com -b e -marca do próprio testador)\n")
	}
	if a.o.modo != "host" {
		fmt.Printf("  host injection: não executada (exige -mode host; com -oob para prova fora de banda)\n")
	}
	fmt.Printf("  recurso       : só a URL passada em -u foi sondada. Se esta borda só guarda ESTÁTICO\n" +
		"                  (.js, .css, imagem), a execução não tocou no que ela de fato guarda —\n" +
		"                  repita contra um recurso estático do mesmo host\n")
	if a.cob.IntervaloMaxMs > 0 {
		ttl := "não declarada"
		if a.cal != nil && a.cal.TTLOK {
			ttl = fmt.Sprintf("%ds", a.cal.TTL)
		}
		obs := ""
		if a.cal != nil && a.cal.TTLObs != 0 {
			obs = fmt.Sprintf("; Age cresceu %d em 2s de intervalo", a.cal.TTLObs)
		}
		if a.cal != nil && a.cal.TTLExpirou {
			obs += "; a entrada MORREU em menos de 2s na calibragem"
		}
		fmt.Printf("  janela        : maior intervalo entre injeção e leitura limpa: %d ms (TTL %s%s).\n"+
			"                  Intervalo maior que a TTL faz o negativo virar expiração, não ausência de bug\n",
			a.cob.IntervaloMaxMs, ttl, obs)
	}
	if a.cob.VariantesPuladas > 0 {
		fmt.Printf("  variantes     : %d variante(s) de Host puladas por falta de -raw\n", a.cob.VariantesPuladas)
	}
	if a.o.reset == "" {
		fmt.Printf("  reset por Host: nenhum e-mail foi disparado (exige -reset e -conta, uma vez por execução)\n")
	}
	if a.cob.MotivoParada != "" {
		fmt.Printf("  parada        : %s\n", a.cob.MotivoParada)
	}
	fmt.Printf("\nA URL canônica (sem buster) NÃO foi envenenada: toda sonda desta execução levou\n" +
		"?hcp=<hex> próprio. O passo de repetir sem o buster não foi executado — a linha\n" +
		"exata está no `cmds` de cada achado, para o dono do programa rodar no ambiente dele.\n")
	fmt.Print(a.comoExpirar())
}

func (a *app) comoExpirar() string {
	a.mu.Lock()
	n := len(a.busters)
	a.mu.Unlock()
	var b strings.Builder
	fmt.Fprintf(&b, "\nCOMO EXPIRAR AS ENTRADAS DESTA EXECUÇÃO\n")
	fmt.Fprintf(&b, "  no máximo %d entrada(s) ?hcp=<hex> foram criadas (é a contagem de URLs com buster\n"+
		"  próprio que esta execução pediu; a que falhou não guardou nada). Cada uma só é\n"+
		"  alcançável por quem conhece o hex desta execução — ou seja, por esta execução.\n", n)
	switch {
	case a.cal != nil && a.cal.TTLOK:
		fmt.Fprintf(&b, "  TTL declarada pela borda: %ds — elas expiram sozinhas nesse prazo", a.cal.TTL)
		if a.cal != nil && a.cal.TTLObs != 0 {
			fmt.Fprintf(&b, " (Age cresceu %d em 2s de intervalo medido)", a.cal.TTLObs)
		}
		fmt.Fprintf(&b, ".\n")
	case a.cal != nil && a.cal.TTLExpirou:
		fmt.Fprintf(&b, "  A entrada medida na calibragem morreu em menos de 2s: as desta execução já expiraram ou expiram em segundos.\n")
	case a.cal != nil && a.cal.TTLObs != 0:
		fmt.Fprintf(&b, "  TTL não declarada; medida pelo Age: cresceu %d em 2s de intervalo.\n", a.cal.TTLObs)
	default:
		fmt.Fprintf(&b, "  TTL não declarada e não medida: NÃO dá para dizer quando elas somem.\n")
	}
	fmt.Fprintf(&b, "  Expiração imediata é ESCRITA na infraestrutura do alvo, e por isso é ação do\n"+
		"  dono do programa, não minha:\n"+
		"    curl -X PURGE '<a URL com o ?hcp= do achado>'   # ou o purge do painel da CDN\n")
	return b.String()
}

func raizDe(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return s
	}
	u.Path, u.RawPath, u.RawQuery, u.Fragment = "/", "", "", ""
	return u.String()
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func uso() {
	fmt.Fprintf(os.Stderr, `cachepoison %s — envenenamento de cache por entrada não-chaveada, cache deception
e Host header injection. A prova é o nonce desta execução voltando numa leitura
LIMPA com HIT: o alvo não tinha como produzir aquela string.

uso:
  cachepoison -u <url> [-mode auto|cache|headers|cloak|deception|host] [flags]

exemplos:
  # o caminho comum: prova o cache, varre o catálogo, tenta cloaking
  cachepoison -u https://alvo.com/ -rate 10 -reads 3 -v

  # só a varredura de cabeçalho, pregada num nó de borda, com catálogo próprio
  cachepoison -u https://alvo.com/pt/home -mode headers -pin 104.18.7.21 \
      -hdrs listas/unkeyed.txt -json | jq -c 'select(.kind=="unkeyed" and .persistiu==true)'

  # cache deception: exige o cookie E a marca do PRÓPRIO testador
  cachepoison -u https://alvo.com/conta/perfil -mode deception \
      -b 'sess=eyJ1IjoxfQ...' -marca 'contact@devpessoal.com' -reads 5

  # Host header injection com prova fora de banda e UM reset
  cachepoison -u https://alvo.com/ -mode host -raw -oob http://10.8.0.7:8000 \
      -ooblog ./oob-logs -reset /account/password/forgot \
      -conta contact+cp1@devpessoal.com -wait 180s

freio (estrutural, não opcional):
  toda sonda leva ?hcp=<hex> próprio, então a entrada envenenada só é alcançável
  por esta execução; -rate tem teto DURO de %d req/s; -reset dispara UM e-mail,
  para o endereço que você passar em -conta, uma vez; a ferramenta não purga
  cache (PURGE/BAN é escrita na infraestrutura do alvo) e não conclui "é seguro".

flags:
`, versao, rateTeto)
	flag.PrintDefaults()
}
