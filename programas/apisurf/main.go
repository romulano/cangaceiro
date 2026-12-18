package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const toolName = "apisurf"

type opcoes struct {
	url      string
	spec     string
	har      string
	nav      string
	rotas    string
	acoes    bool
	invocar  bool
	como     string
	perigo   string
	out      string
	rate     float64
	cve      bool
	c        int
	timeout  time.Duration
	verbose  bool
	maxChunk int
}

var radicaisFinanceiros = []string{
	"purchase", "buy", "pay", "payment", "payout", "charge", "checkout", "refund",
	"topup", "subscri", "invoice", "withdraw", "transfer", "credit", "billing", "balance",
	"comprar", "compra", "pagar", "pagamento", "cobranca", "cobranç", "reembols",
	"assinar", "assinatura", "fatura", "saque", "sacar", "saldo", "transferir",
	"credito", "crédito", "carteira", "boleto", "pix",
}

var radicaisDestrutivos = []string{
	"delete", "remove", "destroy", "drop", "wipe", "purge", "cancel", "revoke",
	"reset", "erase", "truncate",
	"apagar", "remover", "excluir", "deletar", "cancelar", "revogar", "limpar",
	"zerar", "destruir", "encerrar",
}

func tokens(s string) []string {
	var out []string
	cur := make([]rune, 0, 16)
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	rs := []rune(s)
	for i, r := range rs {
		switch {
		case r >= 'A' && r <= 'Z':
			if i > 0 && (rs[i-1] >= 'a' && rs[i-1] <= 'z' || rs[i-1] >= '0' && rs[i-1] <= '9') {
				flush()
			}
			cur = append(cur, r)
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r >= 0x80:
			cur = append(cur, r)
		default:
			flush()
		}
	}
	flush()
	return out
}

func casaRadical(texto string, radicais []string) string {
	toks := tokens(texto)
	junto := strings.Join(toks, "")
	for _, r := range radicais {
		for _, t := range toks {
			if strings.HasPrefix(t, r) {
				return r
			}
		}
	}
	for _, r := range radicaisGrudados {
		if strings.Contains(junto, r) {
			return r
		}
	}
	return ""
}

var radicaisGrudados = []string{"topup", "addfunds", "buycredit", "paymentmethod", "setupintent"}

func main() {
	o := &opcoes{}
	flag.StringVar(&o.url, "u", "", "a raiz do alvo (http://host[:porta][/caminho])")
	flag.StringVar(&o.spec, "spec", "", "OpenAPI 3.x / Swagger 2.0 / Postman v2.1 em JSON (arquivo ou URL). YAML é recusada. Vazio: descobre nos caminhos comuns (/openapi.json, /v3/api-docs, /swagger/v1/swagger.json…) contra a base de -u")
	flag.StringVar(&o.har, "har", "", "HAR 1.2 exportado do DevTools")
	flag.StringVar(&o.nav, "nav", "", "diretório do navcap (rede.json + corpos/)")
	flag.StringVar(&o.rotas, "rotas", "", "rotas cujos chunks minerar, separadas por vírgula, ou @arquivo (padrão: só a de -u)")
	flag.BoolVar(&o.acoes, "acoes", false, "minerar (e, com -invocar, executar) Server Actions do Next.js")
	flag.BoolVar(&o.invocar, "invocar", false, "MANDAR as requisições do corpus; sem ela o único tráfego é o GET dos bundles")
	flag.StringVar(&o.como, "como", "", "identidade: \"Cookie: …\" / \"Authorization: Bearer …\" ou @arquivo")
	flag.StringVar(&o.perigo, "perigo", "", "nome da ÚNICA ação de nome destrutivo liberada nesta execução")
	flag.StringVar(&o.out, "out", "", "diretório do corpus (uma requisição crua por arquivo + corpus.json)")
	flag.Float64Var(&o.rate, "rate", ratePadrao, "teto de requisições por segundo (máximo 20; valor maior é recusado)")
	flag.BoolVar(&o.cve, "cve29927", false, "uma requisição a mais por rota com x-middleware-subrequest (CVE-2025-29927)")
	flag.IntVar(&o.c, "c", 4, "requisições simultâneas (o teto de ritmo continua sendo -rate)")
	flag.DurationVar(&o.timeout, "timeout", 15*time.Second, "timeout por requisição")
	flag.BoolVar(&o.verbose, "v", false, "mostrar cada chunk lido, cada regexp que casou e os valores dos controles")
	flag.IntVar(&o.maxChunk, "max-chunks", 60, "teto de chunks baixados")
	flag.BoolVar(&jsonOut, "json", false, "emitir o NDJSON de EVENTOS.md em stdout")
	flag.Usage = uso
	flag.Parse()

	if flag.NArg() > 0 && o.url == "" {
		o.url = flag.Arg(0)
	}
	if o.url == "" {
		usoErro("falta -u: sem a raiz do alvo não há de onde tirar rota, chunk nem baseline de prefixo")
	}
	if !strings.HasPrefix(o.url, "http://") && !strings.HasPrefix(o.url, "https://") {
		o.url = "http://" + o.url
	}
	if o.rate > rateTeto {
		usoErro(fmt.Sprintf("-rate %g é maior que o teto de %g req/s desta ferramenta. "+
			"O valor é RECUSADO, não rebaixado em silêncio: rebaixar calado é como se acredita ter "+
			"respeitado um limite que não se respeitou. Rode com -rate %g ou menos.", o.rate, rateTeto, rateTeto))
	}
	if o.rate <= 0 {
		usoErro("-rate precisa ser maior que zero: esta ferramenta não roda sem teto de ritmo")
	}
	if o.c < 1 {
		o.c = 1
	}
	if jsonOut {
		jsonW = bufio.NewWriter(os.Stdout)
		jsonEnc = json.NewEncoder(jsonW)
	}
	os.Exit(executar(o, os.Args[1:]))
}

func executar(o *opcoes, argv []string) int {
	emit("begin", evt{"v": 1, "argv": argv, "start": time.Now().UTC().Format(time.RFC3339)})
	t0 := time.Now()

	if err := rodar(o); err != nil {
		fmt.Fprintln(os.Stderr, toolName+": "+err.Error())
		emit("end", evt{"ok": false, "count": jsonCount(), "dur_ms": int(time.Since(t0).Milliseconds()), "err": err.Error()})
		return 1
	}
	emit("end", evt{"ok": true, "count": jsonCount(), "dur_ms": int(time.Since(t0).Milliseconds())})
	return 0
}

type execucao struct {
	o        *opcoes
	cl       *cliente
	lim      *limitador
	ctx      context.Context
	ident    []hdrKV
	corpus   *corpus
	ctrl     *controles
	eps      []*Endpoint
	acoes    []*Acao
	idents   []Ident
	chunks   []Chunk
	rotas    []string
	lidos    map[string]bool
	manifest []string
	links    map[string]bool
	achados  int
	naoTest  []string

	rotasOK   int
	rotasErro int
	ultErro   string
}

func rodar(o *opcoes) error {
	lim := novoLimitador(o.rate)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		fmt.Fprintln(os.Stderr, "\ninterrompido: encerrando e relatando o que NÃO foi testado")
		cancel()
	}()

	e := &execucao{o: o, lim: lim, ctx: ctx, cl: novoCliente(o.timeout, lim),
		ctrl: novoControles(), lidos: map[string]bool{}, links: map[string]bool{}}

	if o.como != "" {
		h, err := lerIdentidade(o.como)
		if err != nil {
			return err
		}
		e.ident = h
	}
	cp, err := novoCorpus(o.out)
	if err != nil {
		return err
	}
	e.corpus = cp

	if !jsonOut {
		fmt.Printf("%s — superfície de API: spec + HAR + bundle\n", toolName)
		fmt.Printf("alvo   : %s\n", o.url)
	}

	if err := e.carregarSpec(); err != nil {
		return err
	}
	if err := e.carregarHAR(); err != nil {
		return err
	}
	if err := e.carregarNav(); err != nil {
		return err
	}
	e.minerarBundles()

	if e.rotasOK == 0 && e.rotasErro > 0 && len(e.eps) == 0 && len(e.acoes) == 0 {
		return fmt.Errorf("nenhuma das %d rota(s) conectou: %s — alvo inalcançável, e isso NÃO é o mesmo que ausência de superfície de API",
			e.rotasErro, e.ultErro)
	}

	e.publicarIdents()
	e.classificarAcoes()
	e.resolverParametros()
	e.escreverCorpus()
	e.imprimirSuperficie()

	if o.invocar {
		e.invocarTudo()
	} else if !jsonOut {
		fmt.Println("\n-invocar DESLIGADA: nada foi mandado ao alvo além do GET dos bundles.")
		fmt.Println("O corpus está escrito para leitura humana antes de qualquer coisa tocar o alvo.")
	}
	e.encerrar()
	return nil
}

var caminhosSpec = []string{
	"/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs",
	"/swagger/v1/swagger.json", "/api-docs", "/api-docs/swagger.json",
	"/api/swagger.json", "/api/openapi.json", "/openapi/v1.json",
	"/api/v1/openapi.json", "/swagger-resources", "/docs/openapi.json",
}

func (e *execucao) descobrirSpec() error {
	if e.o.url == "" {
		return nil
	}
	base := baseDe(e.o.url)
	for _, cam := range caminhosSpec {
		if e.ctx.Err() != nil {
			return e.ctx.Err()
		}
		u := strings.TrimRight(base, "/") + cam
		r := e.cl.fazer(e.ctx, "GET", u, nil, "")
		if r.Err != nil || r.Status != 200 || len(r.Corpo) == 0 {
			continue
		}
		d, err := carregarSpec([]byte(r.Corpo), u)
		if err != nil {
			continue
		}
		eps := d.Endpoints()
		e.eps = append(e.eps, eps...)
		if !jsonOut {
			fmt.Printf("spec   : descoberto em %s — %s %s, %d operação(ões)\n", u, d.tipo, d.versao, len(eps))
		}
		emit("log", evt{"msg": fmt.Sprintf("spec descoberto em %s: %s %s, %d operações", cam, d.tipo, d.versao, len(eps))})
		return nil
	}
	return nil
}

func (e *execucao) carregarSpec() error {
	if e.o.spec == "" {
		return e.descobrirSpec()
	}
	var b []byte
	if strings.HasPrefix(e.o.spec, "http://") || strings.HasPrefix(e.o.spec, "https://") {
		r := e.cl.fazer(e.ctx, "GET", e.o.spec, nil, "")
		if r.Err != nil {
			return fmt.Errorf("-spec %s: %w", e.o.spec, r.Err)
		}
		if r.Status != 200 {
			return fmt.Errorf("-spec %s: o alvo respondeu %d", e.o.spec, r.Status)
		}
		b = []byte(r.Corpo)
	} else {
		var err error
		b, err = os.ReadFile(e.o.spec)
		if err != nil {
			return fmt.Errorf("-spec: %w", err)
		}
	}
	d, err := carregarSpec(b, e.o.spec)
	if err != nil {
		return err
	}
	eps := d.Endpoints()
	e.eps = append(e.eps, eps...)
	if !jsonOut {
		fmt.Printf("spec   : %s %s — %d operação(ões)\n", d.tipo, d.versao, len(eps))
	}
	emit("log", evt{"msg": fmt.Sprintf("spec %s %s: %d operações", d.tipo, d.versao, len(eps))})
	return nil
}

func (e *execucao) carregarHAR() error {
	if e.o.har == "" {
		return nil
	}
	b, err := os.ReadFile(e.o.har)
	if err != nil {
		return fmt.Errorf("-har: %w", err)
	}
	eps, ids, err := lerHAR(b, e.o.har)
	if err != nil {
		return err
	}
	e.eps = append(e.eps, eps...)
	e.idents = append(e.idents, ids...)
	if !jsonOut {
		fmt.Printf("har    : %d requisição(ões) observadas, %d identificador(es) minerado(s)\n", len(eps), len(ids))
	}
	return nil
}

func (e *execucao) carregarNav() error {
	if e.o.nav == "" {
		return nil
	}
	eps, ids, chunks, err := lerNavcap(e.o.nav)
	if err != nil {
		return fmt.Errorf("-nav: %w", err)
	}
	e.eps = append(e.eps, eps...)
	e.idents = append(e.idents, ids...)
	e.chunks = append(e.chunks, chunks...)
	for _, c := range chunks {
		e.lidos[c.URL] = true
	}
	if !jsonOut {
		fmt.Printf("navcap : %d requisição(ões), %d identificador(es), %d chunk(s) já baixados\n", len(eps), len(ids), len(chunks))
	}
	return nil
}

func (e *execucao) rotasAMinerar() []string {
	if e.o.rotas == "" {
		_, cam := partirBase(e.o.url)
		if cam == "" {
			cam = "/"
		}
		return []string{cam}
	}
	txt := e.o.rotas
	if strings.HasPrefix(txt, "@") {
		b, err := os.ReadFile(txt[1:])
		if err != nil {
			fmt.Fprintln(os.Stderr, toolName+": -rotas @"+txt[1:]+": "+err.Error())
			return []string{"/"}
		}
		txt = strings.ReplaceAll(string(b), "\n", ",")
	}
	var out []string
	vistos := map[string]bool{}
	for _, r := range strings.Split(txt, ",") {
		r = strings.TrimSpace(r)
		if r == "" || vistos[r] {
			continue
		}
		if !strings.HasPrefix(r, "/") {
			r = "/" + r
		}
		vistos[r] = true
		out = append(out, r)
	}
	if len(out) == 0 {
		out = []string{"/"}
	}
	return out
}

func (e *execucao) minerarBundles() {
	base := baseDe(e.o.url)
	e.rotas = e.rotasAMinerar()

	tipoRota := map[string][]string{}
	var mu sync.Mutex

	e.pool(len(e.rotas), func(i int) {
		rota := e.rotas[i]
		r := e.cl.fazer(e.ctx, "GET", juntarURL(base, rota), nil, "")
		if r.Err != nil {
			emit("log", evt{"msg": "rota " + rota + ": " + r.Err.Error(), "lvl": "warn"})
			mu.Lock()
			e.rotasErro++
			e.ultErro = r.Err.Error()
			mu.Unlock()
			return
		}
		scripts := scriptsDe(r.Corpo, base)
		mu.Lock()
		e.rotasOK++
		tipoRota[rota] = scripts
		for _, l := range linksDe(r.Corpo) {
			e.links[l] = true
		}
		mu.Unlock()
		emit("http", evt{"url": juntarURL(base, rota), "status": r.Status, "len": r.Len,
			"title": r.Title, "sim": r.Sim, "ms": r.MS, "method": "GET", "ctype": r.CType})
	})

	for _, p := range []string{"/app-build-manifest.json", "/_next/app-build-manifest.json", "/_next/static/app-build-manifest.json"} {
		r := e.cl.fazer(e.ctx, "GET", juntarURL(base, p), nil, "")
		if r.Err != nil || r.Status != 200 {
			continue
		}
		if cs := chunksDoManifesto(r.Corpo); len(cs) > 0 {
			e.manifest = cs
			if e.o.verbose && !jsonOut {
				fmt.Printf("manifesto: %s -> %d chunks declarados\n", p, len(cs))
			}
			break
		}
	}

	var alvos []Chunk
	vistos := map[string]bool{}
	for _, rota := range e.rotas {
		for _, u := range tipoRota[rota] {
			if vistos[u] || e.lidos[u] {
				continue
			}
			vistos[u] = true
			alvos = append(alvos, Chunk{URL: u, Rota: rota})
		}
	}
	if len(alvos) > e.o.maxChunk {
		emit("log", evt{"msg": fmt.Sprintf("teto de -max-chunks (%d) atingido; %d chunk(s) não foram lidos",
			e.o.maxChunk, len(alvos)-e.o.maxChunk), "lvl": "warn"})
		alvos = alvos[:e.o.maxChunk]
	}
	baixados := make([]Chunk, len(alvos))
	e.pool(len(alvos), func(i int) {
		r := e.cl.fazer(e.ctx, "GET", alvos[i].URL, nil, "")
		if r.Err != nil || r.Status != 200 {
			return
		}
		baixados[i] = Chunk{URL: alvos[i].URL, Texto: r.Corpo, Rota: alvos[i].Rota}
	})
	for _, c := range baixados {
		if c.Texto == "" {
			continue
		}
		e.chunks = append(e.chunks, c)
		e.lidos[c.URL] = true
		if e.o.verbose && !jsonOut {
			fmt.Printf("chunk  : %s (%d B, rota %s)\n", c.URL, len(c.Texto), c.Rota)
		}
	}

	porID := map[string]*Acao{}
	for _, c := range e.chunks {
		if e.o.acoes {
			for _, a := range minerarAcoes(c) {
				if ja, ok := porID[a.ID]; ok {
					if ja.Nome == "" && a.Nome != "" {
						ja.Nome, ja.NomeSrc = a.Nome, a.NomeSrc
					}
					if len(ja.Prev) == 0 {
						ja.Prev = a.Prev
					}
					if ja.ArgSrc == "vazio" && a.ArgSrc != "vazio" {
						ja.Args, ja.ArgSrc = a.Args, a.ArgSrc
					}
					continue
				}
				porID[a.ID] = a
				e.acoes = append(e.acoes, a)
			}
		}
		for _, p := range minerarRotas(c.Texto) {
			e.eps = append(e.eps, &Endpoint{Method: "GET", Path: p, Source: "bundle", Params: paramsCaminho(p)})
		}
	}
	sort.SliceStable(e.acoes, func(i, j int) bool { return e.acoes[i].ID < e.acoes[j].ID })
}

func (e *execucao) coberturaChunk() (visto, total int, cegos []string, oraculo, motivo string) {
	visto = len(e.lidos)
	if len(e.manifest) > 0 {
		oraculo = "valido"
		for _, c := range e.manifest {
			if !e.lidosContem(c) {
				cegos = append(cegos, c)
			}
		}
		total = len(e.manifest)
		visto = total - len(cegos)
		if len(cegos) == 0 {
			motivo = "todo chunk declarado no manifesto de build foi lido"
		} else {
			motivo = fmt.Sprintf("%d chunk(s) do manifesto não foram lidos; toda Server Action que vive neles NÃO foi testada", len(cegos))
		}
		return
	}
	oraculo = "cego"
	minadas := map[string]bool{}
	for _, r := range e.rotas {
		minadas[r] = true
	}
	for l := range e.links {
		if !minadas[l] {
			cegos = append(cegos, l)
		}
	}
	sort.Strings(cegos)
	total = -1
	if len(cegos) == 0 {
		motivo = "sem app-build-manifest.json exposto o total de chunks é DESCONHECIDO; nenhuma rota citada na página ficou por minerar"
	} else {
		motivo = fmt.Sprintf("sem app-build-manifest.json exposto o total de chunks é DESCONHECIDO; %d rota(s) citada(s) na página não foram mineradas: %s",
			len(cegos), strings.Join(cegos, ", "))
	}
	return
}

func (e *execucao) lidosContem(c string) bool {
	for u := range e.lidos {
		if strings.HasSuffix(u, c) || strings.HasSuffix(c, caminhoDe(u)) {
			return true
		}
	}
	return false
}

func (e *execucao) classificarAcoes() {
	for _, a := range e.acoes {
		alvo := a.Nome + " " + a.Rota + " " + strings.Join(a.Prev, " ") + " " + a.Args
		switch {
		case casaRadical(alvo, radicaisFinanceiros) != "":
			a.Denied = "financeira"
			a.Testado, a.Why = false, "deny-list financeira (radical \""+casaRadical(alvo, radicaisFinanceiros)+"\"): extraída e listada, NUNCA invocada — não há flag que abra esta lista"
		case casaRadical(alvo, radicaisDestrutivos) != "":
			if e.o.perigo != "" && strings.EqualFold(e.o.perigo, a.Nome) {
				continue
			}
			a.Denied = "destrutiva-sem-perigo"
			a.Testado, a.Why = false, "nome destrutivo (radical \""+casaRadical(alvo, radicaisDestrutivos)+"\"): exige -perigo "+naoVazio(a.Nome, a.ID)
		}
	}
	if e.o.perigo != "" {
		achou := false
		for _, a := range e.acoes {
			if strings.EqualFold(e.o.perigo, a.Nome) {
				achou = true
			}
		}
		if !jsonOut {
			if achou {
				fmt.Printf("\n-perigo: LIBERADA nesta execução, uma única ação: %s\n", e.o.perigo)
			} else {
				fmt.Printf("\n-perigo: %q não casa com nenhuma ação minerada — nada foi liberado\n", e.o.perigo)
			}
		}
	}
}

func (e *execucao) resolverParametros() {
	tab := novaTabela(e.idents)
	for _, ep := range e.eps {
		if len(ep.Params) == 0 {
			continue
		}
		ep.Usados = map[string]string{}
		for _, p := range ep.Params {
			id, ok := tab.paraParametro(ep.Path, p)
			if !ok {
				ep.Falta = append(ep.Falta, p)
				continue
			}
			ep.Usados[p] = id.Valor
		}
	}
}

func (ep *Endpoint) caminhoResolvido() string {
	p := ep.Path
	for k, v := range ep.Usados {
		p = strings.ReplaceAll(p, "{"+k+"}", v)
	}
	if ep.Query != "" {
		p += "?" + ep.Query
	}
	return p
}

func (e *execucao) publicarIdents() {
	vistos := map[string]bool{}
	for _, id := range e.idents {
		k := id.Tipo + "|" + id.Valor + "|" + id.JPath
		if vistos[k] {
			continue
		}
		vistos[k] = true
		ev := evt{"value": id.Valor, "type": id.Tipo, "jpath": id.JPath}
		if id.Origem != "" {
			ev["source"] = id.Origem
		}
		if id.Dono != "" {
			ev["owner"] = id.Dono
		}
		emit("ident", ev)
	}
}

func (e *execucao) escreverCorpus() {
	base := baseDe(e.o.url)
	for _, a := range e.acoes {
		hdrs := []hdrKV{{"Next-Action", a.ID}, {"Content-Type", ctypeAcao}, {"Accept", "text/x-component"}}
		arq := e.corpus.gravar("acao-"+naoVazio(a.Nome, a.ID[:12]), "POST", juntarURL(base, a.Rota), hdrs, a.Args,
			itemCorpus{Origem: "bundle:" + a.Chunk, CType: ctypeAcao, Acao: a.Nome, AcaoID: a.ID})
		a.File = arq
	}
	for _, ep := range e.eps {
		if ep.Source == "har" || ep.Source == "navcap" {
			continue
		}
		if len(ep.Falta) > 0 {
			continue
		}
		var hdrs []hdrKV
		hdrs = append(hdrs, ep.Headers...)
		if ep.CType != "" {
			hdrs = append(hdrs, hdrKV{"Content-Type", ep.CType})
		}
		arq := e.corpus.gravar(strings.ToLower(ep.Method)+"-"+strings.Trim(ep.Path, "/"), ep.Method,
			juntarURL(base, ep.caminhoResolvido()), hdrs, ep.Body,
			itemCorpus{Origem: ep.Source, CType: ep.CType, Idents: ep.Usados})
		ep.File = arq
	}
}

func (e *execucao) imprimirSuperficie() {
	if jsonOut {
		e.emitirSuperficie()
		return
	}
	fmt.Printf("\nrotas mineradas: %s\n", strings.Join(e.rotas, ", "))
	visto, total, cegos, oraculo, motivo := e.coberturaChunk()
	if total >= 0 {
		fmt.Printf("COBERTURA DE CHUNK: %d de %d chunks do manifesto foram lidos", visto, total)
		if len(cegos) > 0 {
			fmt.Printf("; %d não\n", len(cegos))
			fmt.Printf("  %s\n", motivo)
			for _, c := range cegos {
				fmt.Printf("    · %s\n", c)
			}
			if s := sugestaoRotas(e); s != "" {
				fmt.Printf("  Repita com -rotas %s\n", s)
			}
		} else {
			fmt.Println(" — cobertura completa")
		}
	} else {
		fmt.Printf("COBERTURA DE CHUNK: %d chunk(s) lidos; total DESCONHECIDO (%s)\n", visto, oraculo)
		fmt.Printf("  %s\n", motivo)
	}

	if len(e.acoes) > 0 {
		fmt.Printf("\nServer Actions (%d)\n", len(e.acoes))
		for _, a := range e.acoes {
			nome := a.Nome
			if nome == "" {
				nome = "(nome não recuperado)"
			}
			fmt.Printf("  %s  %-28s nome:%-12s id:%s rota:%-10s args:%s (%s)\n",
				a.ID[:8], nome, a.NomeSrc, a.IDSrc, a.Rota, a.Args, a.ArgSrc)
			if len(a.Prev) > 0 {
				fmt.Printf("      previu: %s\n", strings.Join(a.Prev, ", "))
			}
			if a.Denied != "" {
				fmt.Printf("      RECUSADA (%s): %s\n", a.Denied, a.Why)
			}
		}
	}
	nSpec := 0
	for _, ep := range e.eps {
		if ep.Source == "spec" || ep.Source == "postman" || ep.Source == "bundle" {
			nSpec++
		}
	}
	if nSpec > 0 {
		fmt.Printf("\nrotas da superfície (%d)\n", nSpec)
		for _, ep := range e.eps {
			if ep.Source == "har" || ep.Source == "navcap" {
				continue
			}
			marca := " "
			if len(ep.Falta) > 0 {
				marca = "!"
			}
			fmt.Printf(" %s %-6s %-42s %s", marca, ep.Method, ep.Path, ep.Source)
			if len(ep.Usados) > 0 {
				var ps []string
				for k, v := range ep.Usados {
					ps = append(ps, k+"="+v)
				}
				sort.Strings(ps)
				fmt.Printf("  [%s]", strings.Join(ps, " "))
			}
			if len(ep.Falta) > 0 {
				fmt.Printf("  NÃO TESTADA: sem identificador real para {%s}", strings.Join(ep.Falta, "},{"))
			}
			fmt.Println()
		}
	}
	e.emitirSuperficie()
}

func (e *execucao) emitirSuperficie() {
	for _, a := range e.acoes {
		ev := evt{"id": a.ID, "namesrc": a.NomeSrc, "idsrc": a.IDSrc, "route": a.Rota,
			"chunk": a.Chunk, "argsrc": a.ArgSrc, "tested": false}
		if a.Nome != "" {
			ev["name"] = a.Nome
		}
		if a.Args != "" {
			ev["args"] = a.Args
		}
		if len(a.Prev) > 0 {
			ev["predicted"] = a.Prev
		}
		if a.Denied != "" {
			ev["denied"] = a.Denied
		}
		if a.Why != "" {
			ev["why"] = a.Why
		}
		if a.File != "" {
			ev["file"] = a.File
		}
		emit("action", ev)
		emit("finding", evt{"ftype": "next-server-action", "sev": "info",
			"title":  "Server Action do Next.js exposta no bundle: " + a.rotulo(),
			"detail": fmt.Sprintf("id %s minerado de %s (idsrc %s, namesrc %s); a rota que serve é %s. Superfície, não defeito — quem promove a severidade é o next-action-sem-sessao que vier depois.", a.ID, a.Chunk, a.IDSrc, a.NomeSrc, a.Rota),
			"url":    juntarURL(baseDe(e.o.url), a.Rota), "alvo": a.ID,
			"cmds": []string{cmdCurlAcao(baseDe(e.o.url), a.Rota, a.ID, a.Args, nil)}})
	}
	for _, ep := range e.eps {
		if ep.Source == "har" || ep.Source == "navcap" {
			continue
		}
		ev := evt{"url": juntarURL(baseDe(e.o.url), ep.caminhoResolvido()), "method": ep.Method,
			"source": ep.Source, "tested": ep.Testado}
		if len(ep.Falta) > 0 {
			ev["params"] = ep.Falta
			ev["why"] = "sem identificador real para {" + strings.Join(ep.Falta, "},{") + "} — a rota NÃO foi preenchida com um valor inventado"
		}
		if ep.Body != "" {
			ev["body"] = ep.Body
		}
		if ep.CType != "" {
			ev["ctype"] = ep.CType
		}
		if ep.File != "" {
			ev["file"] = ep.File
		}
		if ep.Status > 0 {
			ev["status"], ev["len"], ev["sim"], ev["ms"] = ep.Status, ep.Len, ep.Sim, ep.MS
			if ep.Title != "" {
				ev["title"] = ep.Title
			}
		}
		emit("endpoint", ev)
	}
}

func sugestaoRotas(e *execucao) string {
	minadas := map[string]bool{}
	for _, r := range e.rotas {
		minadas[r] = true
	}
	falta := false
	for l := range e.links {
		if !minadas[l] {
			falta = true
		}
	}
	if !falta {
		return ""
	}
	set := map[string]bool{"/": true}
	for _, r := range e.rotas {
		set[r] = true
	}
	for l := range e.links {
		set[l] = true
	}
	var out []string
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func (e *execucao) pool(n int, f func(int)) {
	if n <= 0 {
		return
	}
	ch := make(chan int)
	var wg sync.WaitGroup
	c := e.o.c
	if c > n {
		c = n
	}
	for i := 0; i < c; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range ch {
				if e.ctx.Err() != nil {
					return
				}
				f(i)
			}
		}()
	}
	for i := 0; i < n; i++ {
		select {
		case ch <- i:
		case <-e.ctx.Done():
			close(ch)
			wg.Wait()
			return
		}
	}
	close(ch)
	wg.Wait()
}

func lerIdentidade(s string) ([]hdrKV, error) {
	if strings.HasPrefix(s, "@") {
		b, err := os.ReadFile(s[1:])
		if err != nil {
			return nil, fmt.Errorf("-como @%s: %w", s[1:], err)
		}
		s = strings.TrimSpace(string(b))
	}
	var out []hdrKV
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			return nil, fmt.Errorf("-como: %q não tem a forma \"Cabecalho: valor\"", l)
		}
		out = append(out, hdrKV{strings.TrimSpace(k), strings.TrimSpace(v)})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("-como: nenhum cabeçalho legível")
	}
	return out, nil
}

func baseDe(u string) string {
	b, _ := partirBase(u)
	return b
}

func partirBase(u string) (base, caminho string) {
	i := strings.Index(u, "://")
	if i < 0 {
		return u, "/"
	}
	resto := u[i+3:]
	j := strings.Index(resto, "/")
	if j < 0 {
		return u, "/"
	}
	return u[:i+3+j], resto[j:]
}

func caminhoDe(u string) string {
	_, c := partirBase(u)
	return strings.TrimPrefix(c, "/")
}

func usoErro(msg string) {
	fmt.Fprintln(os.Stderr, toolName+": "+msg)
	fmt.Fprintln(os.Stderr, "")
	uso()
	os.Exit(2)
}
