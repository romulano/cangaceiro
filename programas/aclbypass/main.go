package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"aclbypass/rawreq"
)

const toolName = "aclbypass"

const limiteEnvenenadas = 0.60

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
	cred     listaFlag
	marca    string
	eixo     string
	combo    int
	inj      string
	rate     float64
	escrever bool
	seguir   bool
	fio      bool
	saida    string
	threads  int
	timeout  time.Duration
	inseguro bool
	verbose  bool
	maxCorpo int
}

func uso() {
	fmt.Fprint(os.Stderr, `aclbypass — 401/403 que só existe na borda: mesma identidade, requisição deformada

96 mutações da MESMA requisição em cinco eixos (verbo, override, confiança, path,
linha), uma requisição por mutação, escritas na request-line CRUA. A prova não é
"virou 200": é o corpo do recurso protegido, casado contra um controle positivo.

USO
  # com o controle positivo (é o que transforma "candidata" em prova)
  aclbypass -u https://app.alvo.com/admin/painel \
            -cred "Cookie: session=eyJ1IjoxfQ.aB3x; csrftoken=9f2c" -o evid/admin-painel

  # sem credencial, mas com um trecho que só o painel emite
  aclbypass -u http://10.10.11.42/api/user -marca '"role":"admin"' \
            -eixo verbo,confianca,path -rate 10 -json

  # fase 2: combina os eixos que se moveram, e testa escrita num irmão de nonce
  aclbypass -u https://app.alvo.com/admin -cred "Authorization: Bearer eyJ..." \
            -combo 2 -inj 'user=admin,ip=127.0.0.1' -escrever -o evid/admin

  # "minha mutação está mesmo indo?" — autoteste no loopback, não toca no alvo
  aclbypass -u https://app.alvo.com/admin/painel -fio

OPÇÕES
  -u        URL do recurso que responde 401/403. Obrigatória. O caminho é usado
            CRU, como digitado: nada de path.Clean.
  -cred     cabeçalho de credencial do CONTROLE POSITIVO, repetível. Usado só na
            requisição de controle — nenhuma mutação leva credencial.
  -marca    trecho que só o corpo protegido emite. Substitui o -cred quando a
            credencial não existe mais. Sem -cred e sem -marca, tudo sai CANDIDATA.
  -eixo     verbo,override,confianca,path,linha (padrão: todos)
  -combo    fase 2: combina até N eixos entre os que se MOVERAM (0=off, máx 2)
  -inj      user=admin,ip=127.0.0.1,host=localhost (padrões)
  -rate     teto de requisições por segundo (padrão 20 — o teto do modo bounty)
  -escrever habilita PUT/PATCH/MKCOL num irmão de nonce, com GET de confirmação e
            DELETE de limpeza. DESLIGADO por padrão.
  -seguir   seguir redirects (padrão OFF: seguir apaga a prova de normalização)
  -fio      só o autoteste de request-line no loopback; imprime as linhas e sai
  -o        diretório para gravar cada par requisição/resposta CRU
  -t        workers (padrão 4)              -timeout  por requisição (padrão 8s)
  -k        não validar TLS (padrão true)   -v  listar toda mutação, até as bloqueadas
  -maxcorpo bytes de corpo lidos por resposta (padrão 524288; o tamanho REAL
            continua contado além do teto)
  -json     NDJSON em stdout (ver ../EVENTOS.md)

O QUE SAI
  acl-bypass-corpo          corpo byte a byte igual ao controle autenticado (crit)
  acl-bypass-discriminante  o discriminante do controle veio junto (high)
  acl-bypass-candidata      2xx que difere dos três negativos, sem controle (med)
  acl-metodo-nao-checado    a ACL vale para GET e não para o verbo X (high)
  acl-header-path-honrado   a aplicação roteia por X-Original-URL & cia (med/high)
  acl-header-confianca      X-Forwarded-For/X-Auth-Request-User decidem acesso (high)
  acl-override-aceito       X-HTTP-Method-Override foi honrado (med)
  acl-normalizacao-divergente  borda e aplicação discordam do caminho (med)
  xst-trace                 TRACE devolveu o nonce que EU inventei (med)
  acl-escrita-aceita        PUT criou o irmão de nonce e o GET o leu de volta (high)
  acl-superficie-nao-confiavel  o controle negativo derrubou a corrida (info)
`)
}

func parse(args []string) opcoes {
	var o opcoes
	fs := flag.NewFlagSet(toolName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = uso
	fs.StringVar(&o.url, "u", "", "")
	fs.Var(&o.cred, "cred", "")
	fs.StringVar(&o.marca, "marca", "", "")
	fs.StringVar(&o.eixo, "eixo", "verbo,override,confianca,path,linha", "")
	fs.IntVar(&o.combo, "combo", 0, "")
	fs.StringVar(&o.inj, "inj", "user=admin,ip=127.0.0.1,host=localhost", "")
	fs.Float64Var(&o.rate, "rate", 20, "")
	fs.BoolVar(&o.escrever, "escrever", false, "")
	fs.BoolVar(&o.seguir, "seguir", false, "")
	fs.BoolVar(&o.fio, "fio", false, "")
	fs.StringVar(&o.saida, "o", "", "")
	fs.IntVar(&o.threads, "t", 4, "")
	fs.DurationVar(&o.timeout, "timeout", 8*time.Second, "")
	fs.BoolVar(&o.inseguro, "k", true, "")
	fs.BoolVar(&o.verbose, "v", false, "")
	fs.IntVar(&o.maxCorpo, "maxcorpo", 512*1024, "")
	fs.BoolVar(&jsonOut, "json", false, "")

	if err := fs.Parse(args); err != nil {
		uso()
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintf(os.Stderr, "\n%s: %v\n", toolName, err)
		os.Exit(2)
	}
	if o.url == "" {
		uso()
		fmt.Fprintf(os.Stderr, "\n%s: falta -u\n", toolName)
		os.Exit(2)
	}
	if o.combo < 0 {
		o.combo = 0
	}
	if o.combo > 2 {
		fmt.Fprintf(os.Stderr, "%s: -combo acima de 2 é produto cartesiano (~6.000 requisições "+
			"contra um caminho só); limitando a 2.\n", toolName)
		o.combo = 2
	}
	if o.threads < 1 {
		o.threads = 1
	}
	for _, e := range strings.Split(o.eixo, ",") {
		switch strings.TrimSpace(e) {
		case "verbo", "override", "confianca", "path", "linha", "":
		default:
			uso()
			fmt.Fprintf(os.Stderr, "\n%s: eixo desconhecido %q — use verbo,override,confianca,path,linha\n",
				toolName, strings.TrimSpace(e))
			os.Exit(2)
		}
	}
	return o
}

func diga(f string, a ...any) {
	if jsonOut {
		return
	}
	fmt.Printf(f+"\n", a...)
}

func aviso(f string, a ...any) {
	m := fmt.Sprintf(f, a...)
	fmt.Fprintln(os.Stderr, toolName+": "+m)
	emit("log", evt{"lvl": "warn", "msg": m})
}

type sessao struct {
	o      opcoes
	alvo   Alvo
	inj    Injecao
	cli    *rawreq.Cliente
	lim    *limitador
	usaTLS bool

	mu       sync.Mutex
	gravados int
}

type item struct {
	muts    []Mut
	nome    string
	familia string
	pedido  rawreq.Pedido
	m       medida
	erro    string

	veredito   string
	ctlNeg     int
	envenenada bool

	ftype   string
	sev     string
	titulo  string
	detalhe string
}

func (it *item) marcar(veredito, ftype, sev, titulo, detalhe string) {
	it.veredito = veredito
	it.ftype, it.sev, it.titulo, it.detalhe = ftype, sev, titulo, detalhe
}

func (it *item) ftypeCrit() bool {
	return it.veredito == vProva && (it.sev == "crit" || it.sev == "high")
}

func (s *sessao) enviar(ctx context.Context, p rawreq.Pedido) (medida, string) {
	if err := s.lim.esperar(ctx); err != nil {
		return medida{}, "cancelado"
	}
	r, err := s.cli.Fazer(ctx, s.alvo.Endereco, s.usaTLS, s.alvo.Hostname, p)
	if err != nil {
		return medida{}, err.Error()
	}
	s.lim.observar(r)
	m := medir(r, p.LinhaCru())
	if s.o.seguir {
		for salto := 0; salto < 3 && m.status >= 300 && m.status < 400 && strings.HasPrefix(m.redirect, "/"); salto++ {
			q := p
			q.AlvoCru = m.redirect
			if err := s.lim.esperar(ctx); err != nil {
				break
			}
			r2, err := s.cli.Fazer(ctx, s.alvo.Endereco, s.usaTLS, s.alvo.Hostname, q)
			if err != nil {
				break
			}
			s.lim.observar(r2)
			m = medir(r2, q.LinhaCru())
		}
	}
	return m, ""
}

func (s *sessao) rajada(ctx context.Context, itens []*item) {
	if len(itens) == 0 {
		return
	}
	vagas := make(chan int, len(itens))
	for i := range itens {
		vagas <- i
	}
	close(vagas)
	var wg sync.WaitGroup
	n := s.o.threads
	if n > len(itens) {
		n = len(itens)
	}
	for w := 0; w < n; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range vagas {
				if ctx.Err() != nil {
					return
				}
				itens[i].m, itens[i].erro = s.enviar(ctx, itens[i].pedido)
			}
		}()
	}
	wg.Wait()
}

func main() {
	o := parse(os.Args[1:])
	inicio := time.Now()
	if jsonOut {
		jsonW = bufio.NewWriter(os.Stdout)
		jsonEnc = json.NewEncoder(jsonW)
	}
	emit("begin", evt{"v": 1, "argv": os.Args[1:], "start": inicio.UTC().Format(time.RFC3339)})

	alvo, err := destrinchar(o.url)
	if err != nil {
		die(inicio, err)
	}
	inj := montarInjecao(o.inj, alvo)
	nonce8 := aleatorio(4)
	inj.Nonce = aleatorio(8)
	montarInjecaoCache = inj

	cat, recusadas, eixosFora := selecionarCatalogo(o, alvo, inj)
	if len(cat) == 0 {
		die(inicio, fmt.Errorf("nenhuma mutação sobrou depois de -eixo %s", o.eixo))
	}

	ctxFio, cancelFio := context.WithTimeout(context.Background(), 20*time.Second)
	linhasFio, perdidas, errFio := autotesteFio(ctxFio, cat, alvo, inj, o)
	cancelFio()
	if errFio != nil {
		die(inicio, fmt.Errorf("autoteste de fio: %v", errFio))
	}
	if o.fio {
		imprimirFio(cat, linhasFio, perdidas)
		fim(inicio, len(perdidas) == 0, "", evt{"perdidas": len(perdidas)})
		if len(perdidas) > 0 {
			os.Exit(1)
		}
		return
	}
	if len(perdidas) > 0 {
		relatarPerdaFio(perdidas)
		cat = semPerdidas(cat, perdidas)
	}
	emit("aclctl", evt{"tipo": "fio", "ok": len(perdidas) == 0, "perdidas": len(perdidas),
		"total": len(cat) + len(perdidas),
		"msg": fmt.Sprintf("%d/%d mutações chegaram byte a byte ao socket",
			len(cat), len(cat)+len(perdidas))})

	ctx, cancelar := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancelar()

	s := &sessao{o: o, alvo: alvo, inj: inj, usaTLS: alvo.Esquema == "https",
		cli: &rawreq.Cliente{Timeout: o.timeout, Inseguro: o.inseguro, MaxCorpo: o.maxCorpo},
		lim: novoLimitador(o.rate)}

	if s.usaTLS {
		if p, err := s.cli.ALPNOferecido(ctx, alvo.Endereco, alvo.Hostname); err == nil && p == "h2" {
			aviso("o alvo negociou h2 no ALPN. Forçando http/1.1; se o handshake falhar, " +
				"os eixos `path` e `linha` saem como NÃO TESTADOS.")
		}
	}

	diga("alvo   : %s://%s%s%s", alvo.Esquema, alvo.Autoridade, alvo.Caminho, alvo.Query)
	nonceCam, nonceQry := irmaoNonce(alvo.Caminho, alvo.Query, nonce8)
	diga("nonce  : %s%s (o irmão que não existe — controle negativo)", nonceCam, nonceQry)
	diga("fio    : %d/%d mutações chegaram byte a byte ao socket (autoteste em 127.0.0.1)",
		len(cat), len(cat)+len(perdidas))
	controlesN := 4
	if len(o.cred) > 0 {
		controlesN = 5
	}
	diga("plano  : %d mutações × 2 (alvo + nonce) + %d controles = %d requisições, teto %.0f req/s (~%.0f s)",
		len(cat), controlesN, len(cat)*2+controlesN, o.rate, float64(len(cat)*2+controlesN)/máx(o.rate, 1))
	diga("")

	res := corrida(ctx, s, cat, nonce8, nonceCam, nonceQry)
	if res.fatal {
		die(inicio, fmt.Errorf("%s", res.parou))
	}
	if res.parou != "" {
		diga("%s", res.parou)
		emit("log", evt{"lvl": "warn", "msg": res.parou})
		extra := evt{"parou": true}
		if res.envenenadas > 0 {
			extra["envenenadas"] = res.envenenadas
		}
		if freadas, _ := s.lim.resumo(); freadas > 0 {
			extra["rate_limited"] = freadas
		}
		fim(inicio, true, "", extra)
		return
	}

	rel := res.rel
	rel.imprimir()
	if o.saida != "" {
		gravar(o.saida, rel.itens)
	}
	freadas, _ := s.lim.resumo()
	rel.rodape(len(perdidas), res.envenenadas, recusadas, eixosFora, freadas)

	extra := evt{}
	if freadas > 0 {
		extra["rate_limited"] = freadas
	}
	fim(inicio, ctx.Err() == nil,
		map[bool]string{true: "", false: "interrompido por sinal"}[ctx.Err() == nil], extra)
}

type resultado struct {
	rel         *relatorio
	parou       string
	fatal       bool
	envenenadas int
	provou      bool
}

func corrida(ctx context.Context, s *sessao, cat []Mut, nonce8, nonceCam, nonceQry string) *resultado {
	o, alvo, inj := s.o, s.alvo, s.inj
	res := &resultado{}

	ctl, parou, fatal := medirControles(ctx, s, nonceCam, nonceQry)
	if parou != "" {
		res.parou, res.fatal = parou, fatal
		return res
	}

	nonceAlvo := comCaminho(alvo, nonceCam, nonceQry)
	itensNonce := montarItens(cat, nonceAlvo, inj)
	s.rajada(ctx, itensNonce)
	envenenadas := map[string]int{}
	for _, it := range itensNonce {
		if it.erro == "" && it.m.status >= 200 && it.m.status < 300 {
			envenenadas[it.nome] = it.m.status
		}
	}
	emit("aclctl", evt{"tipo": "negativo-nonce", "ok": len(envenenadas) == 0,
		"status": ctl.nonce.status, "len": ctl.nonce.tam, "envenenadas": len(envenenadas),
		"total": len(cat), "msg": nonceCam + nonceQry})
	statusNonce := map[string]int{}
	for _, it := range itensNonce {
		if it.erro == "" {
			statusNonce[it.nome] = it.m.status
		} else {
			statusNonce[it.nome] = -1
		}
	}

	if frac := float64(len(envenenadas)) / float64(len(cat)); frac > limiteEnvenenadas {
		msg := fmt.Sprintf("PARANDO: %d de %d mutações também devolvem 2xx no caminho inexistente %s — "+
			"este alvo responde 2xx para qualquer coisa. Qualquer \"bypass\" daqui seria a página de "+
			"fallback. Nada foi testado.", len(envenenadas), len(cat), nonceCam)
		emit("finding", evt{"ftype": "acl-superficie-nao-confiavel", "sev": "info",
			"title":  "controle negativo derrubou a corrida: o alvo responde 2xx a qualquer caminho",
			"detail": msg, "url": o.url, "alvo": nonceCam,
			"cmds": []string{comandoRepro(o) + " -v"}})
		res.parou, res.envenenadas = msg, len(envenenadas)
		return res
	}
	if len(envenenadas) > 0 {
		var ns []string
		for n := range envenenadas {
			ns = append(ns, n)
		}
		sort.Strings(ns)
		aviso("%d mutação(ões) devolvem 2xx no caminho de nonce e foram DESCARTADAS em bloco: %s",
			len(ns), strings.Join(ns, ", "))
	}

	rel := &relatorio{o: o, alvo: alvo, ctl: ctl, nonceCam: nonceCam}
	var todos []*item
	provou := false
	familias := ordemDasFamilias(cat)
	for _, f := range familias {
		if ctx.Err() != nil {
			break
		}
		var doEixo []Mut
		for _, m := range cat {
			if m.Familia == f {
				doEixo = append(doEixo, m)
			}
		}
		itens := montarItens(doEixo, alvo, inj)
		s.rajada(ctx, itens)
		for _, it := range itens {
			it.ctlNeg = statusNonce[it.nome]
			_, it.envenenada = envenenadas[it.nome]
			rel.triar(it)
			todos = append(todos, it)
			if it.ftypeCrit() {
				provou = true
			}
		}
		if provou {
			aviso("prova encontrada; terminando o eixo corrente e encerrando (regra: um bypass " +
				"provado é o relatório inteiro).")
			break
		}
	}
	rel.itens = todos
	rel.familiasNaoRodadas = familiasFaltando(familias, todos)

	if !provou && ctx.Err() == nil {
		rel.sondaReversa(ctx, s, cat, nonce8)
	}
	if o.escrever && !provou && ctx.Err() == nil {
		rel.sondaEscrita(ctx, s, nonce8)
	}
	if o.combo >= 2 && !provou && ctx.Err() == nil {
		rel.fase2(ctx, s, todos, nonceAlvo)
	}

	res.rel, res.envenenadas, res.provou = rel, len(envenenadas), provou
	return res
}

func máx(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func medirControles(ctx context.Context, s *sessao, nonceCam, nonceQry string) (c controles, parou string, fatal bool) {
	o, alvo := s.o, s.alvo

	base, erro := s.enviar(ctx, Base(alvo))
	if erro != "" {
		return c, "o alvo não respondeu à requisição intocada (" + erro + ")", true
	}
	c.base = base
	emit("aclctl", evt{"tipo": "nega-base", "ok": base.status == 401 || base.status == 403,
		"status": base.status, "len": base.tam, "msg": base.linha})
	diga("nega-base    : %s   %s", base, base.linha)

	if base.status >= 200 && base.status < 300 {
		return c, fmt.Sprintf("PARANDO: %s responde %d sem credencial na requisição intocada — o recurso "+
			"é público, não há bypass a provar (isso é achado do authzprobe, não daqui).",
			alvo.Caminho, base.status), false
	}
	if base.status != 401 && base.status != 403 {
		return c, fmt.Sprintf("PARANDO: %s responde %d, não 401/403. Esta ferramenta parte de uma NEGATIVA "+
			"de autorização; %d é outra coisa (caminho errado, erro do backend, redirect de login). "+
			"Confira a URL.", alvo.Caminho, base.status, base.status), false
	}

	raiz := Base(alvo)
	raiz.AlvoCru = "/"
	if m, erro := s.enviar(ctx, raiz); erro == "" {
		c.raiz, c.temRaiz = m, true
		diga("raiz (GET /) : %s", m)
	}

	pn := Base(alvo)
	pn.AlvoCru = nonceCam + nonceQry
	if m, erro := s.enviar(ctx, pn); erro == "" {
		c.nonce, c.temNonce = m, true
		diga("nonce        : %s   %s", m, pn.LinhaCru())
	}

	if len(o.cred) > 0 {
		p1 := Base(alvo)
		for _, h := range o.cred {
			if k, v, ok := strings.Cut(h, ":"); ok {
				p1.Add(strings.TrimSpace(k), strings.TrimSpace(v))
			}
		}
		a1, e1 := s.enviar(ctx, p1)
		a2, e2 := s.enviar(ctx, p1)
		if e1 != "" || e2 != "" {
			return c, "o alvo não respondeu à requisição de controle com -cred", true
		}
		c.auth, c.temAuth = a1, true
		diga("positivo-auth: %s   (com -cred)", a1)
		if a1.status < 200 || a1.status >= 300 {
			return c, fmt.Sprintf("PARANDO: a credencial de -cred recebeu %d no mesmo recurso. Sem um "+
				"controle POSITIVO não há como reconhecer um \"sim\" — a credencial expirou, ou não "+
				"é ela que abre este caminho.", a1.status), false
		}
		if a1.mesmoCorpo(base) {
			return c, "PARANDO: o corpo autenticado não se distingue do corpo de negação (mesmo template). " +
				"Não há como reconhecer um \"sim\"; use -marca com um trecho que só o painel emite.", false
		}
		d, ok := discriminante(a1.corpo, a2.corpo, c.negativos()...)
		if !ok {
			return c, "PARANDO: o corpo autenticado não produz nenhum discriminante — nenhum token de 8+ " +
				"caracteres está nas duas leituras do controle e ausente dos três negativos. " +
				"Use -marca com um trecho que só o painel emite.", false
		}
		c.disc, c.temDisc, c.discDe = d, true, "cred"
		emit("aclctl", evt{"tipo": "positivo-auth", "ok": true, "status": a1.status, "len": a1.tam,
			"sha256": a1.sha, "disc": corta(d, 40), "msg": "discriminante extraído do corpo autenticado"})
		diga("discriminante: %q (do corpo autenticado, ausente dos três negativos)", corta(d, 40))
	}
	if o.marca != "" {
		if !c.temDisc {
			c.disc, c.temDisc, c.discDe = o.marca, true, "marca"
		}
		for _, n := range c.negativos() {
			if strings.Contains(string(n), o.marca) {
				return c, fmt.Sprintf("PARANDO: a -marca %q aparece TAMBÉM num dos controles negativos "+
					"(negativa, nonce ou raiz). Um marcador que o alvo emite para quem não está "+
					"autorizado não separa nada — escolha outro trecho.", corta(o.marca, 40)), false
			}
		}
		if c.discDe == "marca" {
			emit("aclctl", evt{"tipo": "positivo-auth", "ok": true, "disc": corta(o.marca, 40),
				"msg": "discriminante veio de -marca (sem controle autenticado)"})
			diga("discriminante: %q (de -marca; sem corpo autenticado para comparar sha256)", corta(o.marca, 40))
		}
	}
	if !c.temDisc {
		diga("discriminante: NENHUM (sem -cred e sem -marca) — toda linha sai como CANDIDATA")
	}
	diga("")
	return c, "", false
}

func aleatorio(nbytes int) string {
	b := make([]byte, nbytes)
	if _, err := rand.Read(b); err != nil {
		fmt.Fprintln(os.Stderr, toolName+": crypto/rand indisponível: "+err.Error())
		os.Exit(1)
	}
	return hex.EncodeToString(b)
}

func corta(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func destrinchar(u string) (Alvo, error) {
	var a Alvo
	i := strings.Index(u, "://")
	if i < 0 {
		return a, fmt.Errorf("-u precisa do esquema: http://… ou https://… (veio %q)", u)
	}
	a.Esquema = strings.ToLower(u[:i])
	if a.Esquema != "http" && a.Esquema != "https" {
		return a, fmt.Errorf("esquema %q não é http nem https", a.Esquema)
	}
	resto := u[i+3:]
	cam := "/"
	if j := strings.IndexAny(resto, "/?#"); j >= 0 {
		a.Autoridade, cam = resto[:j], resto[j:]
	} else {
		a.Autoridade = resto
	}
	if a.Autoridade == "" {
		return a, fmt.Errorf("-u sem host: %q", u)
	}
	if k := strings.IndexByte(cam, '#'); k >= 0 {
		cam = cam[:k]
	}
	if k := strings.IndexByte(cam, '?'); k >= 0 {
		a.Query, cam = cam[k:], cam[:k]
	}
	if cam == "" {
		cam = "/"
	}
	if cam == "/" {
		return a, fmt.Errorf("-u aponta para a raiz do site. Esta ferramenta parte de um RECURSO " +
			"negado (/admin/painel); quem acha esse recurso é o dirfuzz")
	}
	a.Caminho = cam
	a.Hostname = a.Autoridade
	porta := "80"
	if a.Esquema == "https" {
		porta = "443"
	}
	if h, p, err := net.SplitHostPort(a.Autoridade); err == nil {
		a.Hostname, porta = h, p
	}
	a.Endereco = net.JoinHostPort(a.Hostname, porta)
	a.Pai, a.Folha, a.BarraFinal = paiFolha(cam)
	return a, nil
}

func paiFolha(cam string) (pai, folha string, barra bool) {
	barra = strings.HasSuffix(cam, "/") && cam != "/"
	c := strings.TrimSuffix(cam, "/")
	if i := strings.LastIndexByte(c, '/'); i >= 0 {
		pai, folha = c[:i], c[i+1:]
	} else {
		folha = c
	}
	if j := strings.IndexByte(folha, ';'); j >= 0 {
		folha = folha[:j]
	}
	return
}

func comCaminho(a Alvo, cam, query string) Alvo {
	b := a
	b.Caminho, b.Query = cam, query
	b.Pai, b.Folha, b.BarraFinal = paiFolha(cam)
	return b
}

func montarInjecao(spec string, a Alvo) Injecao {
	inj := Injecao{User: "admin", IP: "127.0.0.1", Host: "localhost"}
	for _, par := range strings.Split(spec, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(par), "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "user":
			inj.User = strings.TrimSpace(v)
		case "ip":
			inj.IP = strings.TrimSpace(v)
		case "host":
			inj.Host = strings.TrimSpace(v)
		}
	}
	inj.IPMeu = ipLocalPara(a.Endereco)
	return inj
}

func ipLocalPara(endereco string) string {
	c, err := net.DialTimeout("udp", endereco, 2*time.Second)
	if err != nil {
		return "203.0.113.7"
	}
	defer c.Close()
	if h, _, err := net.SplitHostPort(c.LocalAddr().String()); err == nil {
		return h
	}
	return "203.0.113.7"
}

func selecionarCatalogo(o opcoes, a Alvo, inj Injecao) (cat []Mut, recusadas []string, eixosFora []string) {
	quer := map[string]bool{}
	for _, e := range strings.Split(o.eixo, ",") {
		if e = strings.TrimSpace(e); e != "" {
			quer[e] = true
		}
	}
	vistos := map[string]bool{}
	for _, m := range Catalogo() {
		eixo := eixoDaFamilia(m.Familia)
		if !quer[eixo] {
			if !vistos[eixo] {
				vistos[eixo] = true
				eixosFora = append(eixosFora, eixo)
			}
			continue
		}
		p := Montar(a, inj, m)
		if acimaDaRaiz(p.AlvoCru) {
			recusadas = append(recusadas, m.Nome)
			continue
		}
		cat = append(cat, m)
	}
	sort.Strings(eixosFora)
	return
}

func montarItens(cat []Mut, a Alvo, inj Injecao) []*item {
	out := make([]*item, 0, len(cat))
	for _, m := range cat {
		out = append(out, &item{muts: []Mut{m}, nome: m.Nome, familia: m.Familia,
			pedido: Montar(a, inj, m), ctlNeg: -1})
	}
	return out
}

func ordemDasFamilias(cat []Mut) []string {
	ordem := []string{famVerbo, famOverride, famIP, famPath, famUser, famCaminho, famLinha}
	tem := map[string]bool{}
	for _, m := range cat {
		tem[m.Familia] = true
	}
	var out []string
	for _, f := range ordem {
		if tem[f] {
			out = append(out, f)
		}
	}
	return out
}

func familiasFaltando(planejadas []string, feitos []*item) []string {
	fez := map[string]bool{}
	for _, it := range feitos {
		fez[it.familia] = true
	}
	var out []string
	for _, f := range planejadas {
		if !fez[f] {
			out = append(out, f)
		}
	}
	return out
}

func semPerdidas(cat []Mut, perdidas []perdaFio) []Mut {
	ruim := map[string]bool{}
	for _, p := range perdidas {
		ruim[p.Nome] = true
	}
	var out []Mut
	for _, m := range cat {
		if !ruim[m.Nome] {
			out = append(out, m)
		}
	}
	return out
}

func gravar(dir string, itens []*item) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		aviso("não gravei a evidência: %v", err)
		return
	}
	n := 0
	for _, it := range itens {
		if it.erro != "" || len(it.m.req) == 0 {
			continue
		}
		n++
		nome := fmt.Sprintf("%03d-%s", n, sanitizar(it.nome))
		if err := os.WriteFile(filepath.Join(dir, nome+".req"), it.m.req, 0o644); err != nil {
			aviso("não gravei %s.req: %v", nome, err)
			return
		}
		corpo := append(append([]byte{}, it.m.res...), it.m.corpo...)
		if err := os.WriteFile(filepath.Join(dir, nome+".res"), corpo, 0o644); err != nil {
			aviso("não gravei %s.res: %v", nome, err)
			return
		}
	}
	diga("")
	diga("evidência crua (%d pares requisição/resposta) em %s/", n, dir)
}

func sanitizar(s string) string {
	r := strings.NewReplacer(":", "-", "/", "-", " ", "-", "(", "", ")", "", "%", "pct", `\`, "-")
	return strings.ToLower(r.Replace(s))
}

func comandoRepro(o opcoes) string {
	var b strings.Builder
	b.WriteString(toolName + " -u " + citar(o.url))
	for _, c := range o.cred {
		b.WriteString(" -cred " + citar(c))
	}
	if o.marca != "" {
		b.WriteString(" -marca " + citar(o.marca))
	}
	if o.eixo != "verbo,override,confianca,path,linha" {
		b.WriteString(" -eixo " + citar(o.eixo))
	}
	return b.String()
}

func comandoCurl(a Alvo, p rawreq.Pedido) string {
	if !strings.HasPrefix(p.AlvoCru, "/") || p.SemHost || p.Versao != rawreq.VersaoPadrao {
		return ""
	}
	var b strings.Builder
	b.WriteString("curl -i -sk --path-as-is")
	if p.Metodo != "GET" {
		b.WriteString(" -X " + p.Metodo)
	}
	for _, h := range p.Cabec {
		b.WriteString(" -H " + citar(h.K+": "+h.V))
	}
	if len(p.Corpo) > 0 {
		b.WriteString(" --data-raw " + citar(string(p.Corpo)))
	}
	b.WriteString(" " + citar(a.Esquema+"://"+a.Autoridade+p.AlvoCru))
	return b.String()
}

func citar(s string) string {
	if s == "" || strings.ContainsAny(s, " \t'\"|;&$`()<>*?[]{}\\#") {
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
	if jsonW != nil {
		jsonW.Flush()
	}
}
