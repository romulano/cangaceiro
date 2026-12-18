package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	toolName  = "gitdump"
	uaPadrao  = "Mozilla/5.0 (compatible; gitdump/1.0)"
	rateTeto  = 20.0
	maxPadrao = 5000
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
	u         string
	saida     string
	hist      bool
	rate      float64
	max       int
	packs     listaFlag
	rangeMode string
	seg       bool
	headers   listaFlag
	dsstore   bool
	svn       bool
	conc      int
	timeout   time.Duration
	inseguro  bool
	verbose   bool
}

var interrompido atomic.Bool

func main() {
	op := &opcoes{}
	flag.StringVar(&op.u, "u", "", "URL do .git/ exposto, ou a base (a ferramenta acrescenta .git/) — obrigatório")
	flag.StringVar(&op.saida, "o", "", "diretório de saída (padrão gitdump-<host>/)")
	flag.BoolVar(&op.hist, "hist", false, "minerar TODO o histórico alcançável: pais, refs não mergeados e reflog")
	flag.Float64Var(&op.rate, "rate", rateTeto, "requisições por segundo (padrão e TETO 20)")
	flag.IntVar(&op.max, "max", maxPadrao, "teto de objetos baixados por execução")
	flag.Var(&op.packs, "pack", "nome ou URL do packfile quando objects/info/packs não existe; repetível")
	flag.StringVar(&op.rangeMode, "range", "auto", "baixar só as faixas necessárias do .pack: auto|on|off")
	flag.BoolVar(&op.seg, "seg", false, "só mineração de segredo: não materializa a árvore em disco")
	flag.Var(&op.headers, "H", "cabeçalho extra, repetível (-H 'Cookie: session=…')")
	flag.BoolVar(&op.dsstore, "dsstore", false, "baixar e decodificar .DS_Store (nomes fora de qualquer wordlist)")
	flag.BoolVar(&op.svn, "svn", false, "modo .svn PARCIAL (sem leitor de SQLite; a cobertura sai reduzida e declarada)")
	flag.IntVar(&op.conc, "c", 8, "requisições simultâneas (o pool nunca ultrapassa o -rate)")
	flag.DurationVar(&op.timeout, "timeout", 20*time.Second, "timeout por requisição")
	flag.BoolVar(&op.inseguro, "k", false, "já começar sem validar o certificado TLS (a queda é automática quando ele falha)")
	flag.BoolVar(&op.verbose, "v", false, "listar cada requisição no stderr")
	flag.BoolVar(&jsonOut, "json", false, "emitir NDJSON em stdout conforme EVENTOS.md")
	flag.Usage = uso
	flag.Parse()

	if op.u == "" {
		uso()
		fmt.Fprintln(os.Stderr, "\nerro: -u é obrigatório")
		os.Exit(2)
	}
	if flag.NArg() > 0 {
		uso()
		fmt.Fprintf(os.Stderr, "\nerro: argumento solto %q — a URL vai em -u\n", flag.Arg(0))
		os.Exit(2)
	}
	if op.rate <= 0 || op.rate > rateTeto {
		uso()
		fmt.Fprintf(os.Stderr, "\nerro: -rate %.4g fora da faixa. O teto é %.0f req/s e não é sugestão: "+
			"o alvo é produção de terceiro e um dump são milhares de requisições.\n", op.rate, rateTeto)
		os.Exit(2)
	}
	if op.rangeMode != "auto" && op.rangeMode != "on" && op.rangeMode != "off" {
		uso()
		fmt.Fprintf(os.Stderr, "\nerro: -range %q não é auto, on nem off\n", op.rangeMode)
		os.Exit(2)
	}
	if op.max < 1 {
		uso()
		fmt.Fprintln(os.Stderr, "\nerro: -max precisa ser >= 1")
		os.Exit(2)
	}
	if op.conc < 1 {
		op.conc = 1
	}
	if jsonOut {
		jsonW = bufio.NewWriter(os.Stdout)
		jsonEnc = json.NewEncoder(jsonW)
	}

	base, err := normalizarBase(op.u)
	if err != nil {
		uso()
		fmt.Fprintf(os.Stderr, "\nerro: %v\n", err)
		os.Exit(2)
	}
	if op.saida == "" && !op.seg {
		h, _ := url.Parse(base)
		op.saida = "gitdump-" + strings.ReplaceAll(h.Host, ":", "_")
	}
	if op.seg {
		op.saida = ""
	}

	inicio := time.Now()
	emit("begin", evt{"v": 1, "argv": os.Args[1:], "start": inicio.UTC().Format(time.RFC3339),
		"alvo": base})

	ctx, cancelar := context.WithCancel(context.Background())
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		interrompido.Store(true)
		fmt.Fprintf(os.Stderr, "\n%s: interrompido — relatando o que já veio e o que ficou por testar\n", toolName)
		cancelar()
	}()
	defer cancelar()

	ok, msg := rodar(ctx, op, base)
	fim := evt{"ok": ok, "count": jsonCount(), "dur_ms": time.Since(inicio).Milliseconds()}
	if !ok && msg != "" {
		fim["err"] = msg
	}
	emit("end", fim)
	if !ok {
		os.Exit(1)
	}
}

func normalizarBase(s string) (string, error) {
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("URL inválida: %w", err)
	}
	if u.Host == "" {
		return "", fmt.Errorf("URL sem host: %q", s)
	}
	u.RawQuery, u.Fragment = "", ""
	p := u.Path
	switch {
	case strings.HasSuffix(p, "/.git/"), strings.HasSuffix(p, ".git/"):
	case strings.HasSuffix(p, ".git"):
		p += "/"
	default:
		if !strings.HasSuffix(p, "/") {
			p += "/"
		}
		p += ".git/"
	}
	u.Path = p
	return u.String(), nil
}

func cabecalhosExtra(l []string) ([][2]string, error) {
	var out [][2]string
	for _, h := range l {
		i := strings.IndexByte(h, ':')
		if i <= 0 {
			return nil, fmt.Errorf("cabeçalho %q não está no formato 'Nome: valor'", h)
		}
		out = append(out, [2]string{strings.TrimSpace(h[:i]), strings.TrimSpace(h[i+1:])})
	}
	return out, nil
}

func rodar(ctx context.Context, op *opcoes, base string) (bool, string) {
	extra, err := cabecalhosExtra(op.headers)
	if err != nil {
		fmt.Fprintf(os.Stderr, "erro: %v\n", err)
		return false, err.Error()
	}
	c := novoCliente(ctx, base, op.rate, extra, op.timeout, op.inseguro, op.verbose)

	saida("%s — %s\n", toolName, base)

	cal, slug, err := calibrar(c)
	if err != nil {
		fmt.Fprintf(os.Stderr, "\nCONTROLE FALHOU: %v\n", err)
		if slug != "" {
			emit("finding", evt{"ftype": slug, "sev": "info",
				"title":  "superfície não confiável em " + base,
				"detail": err.Error(), "url": base, "alvo": base})
			emit("cobertura", evt{"alvo": base, "testados": 0, "nao_testados": 1,
				"cegos": []string{"repositório inteiro"}, "oraculo": "invalido",
				"motivo": err.Error()})
			saida("\nPAREI antes de baixar qualquer objeto. %s\n", err.Error())
			saida("Nada foi gravado em disco.\n")
		} else if cal != nil && cal.Nonce1 != 0 && cal.HeadStatus != 0 {
			emit("cobertura", evt{"alvo": base, "testados": 1, "nao_testados": 0,
				"cegos": []string{}, "oraculo": "valido", "motivo": err.Error()})
			saida("\n%s\n", err.Error())
			saida("Nada foi gravado em disco.\n")
		} else {
			emit("cobertura", evt{"alvo": base, "testados": 0, "nao_testados": 1,
				"cegos": []string{"alvo inalcançável"}, "oraculo": "cego", "motivo": err.Error()})
			saida("\n%s\n", err.Error())
			saida("NÃO houve medição: o alvo não respondeu. Isto não diz nada sobre o .git dele.\n")
		}
		relatarTLS(c)
		saida("\nNÃO TESTADO (a ausência de achado aqui não é ausência de vulnerabilidade)\n")
		for _, l := range naoTestadoNaParada(op, base) {
			saida("  - %s\n", l)
		}
		return false, err.Error()
	}
	saida("controle : nonce %d e %d em caminhos de 16/38 hex aleatórios (nenhum 2xx)\n", cal.Nonce1, cal.Nonce2)
	alvoHead := cal.HeadRef
	if alvoHead == "" {
		alvoHead = curto(cal.HeadSha)
	}
	saida("           HEAD = %s · config %s\n", alvoHead, seSim(cal.ConfigOK, "com repositoryformatversion", "ausente ou sem a chave"))
	relatarTLS(c)

	if cal.SmartHTTP {
		msg := "o servidor oferece smart HTTP (info/refs?service=git-upload-pack): aqui você não precisa de mim"
		saida("\n%s.\n  git clone %s\n", msg, base)
		emit("finding", evt{"ftype": "git-exposed", "sev": "high",
			"title":  "repositório Git exposto com smart HTTP em " + base,
			"detail": msg + " — reconstruir por HTTP burro o que um clone traz completo é gastar mil requisições do alvo",
			"url":    base, "alvo": base,
			"cmds": []string{"git clone " + base}})
		return true, ""
	}

	emit("finding", evt{"ftype": "git-exposed", "sev": "high",
		"title": "repositório Git exposto em " + base,
		"detail": fmt.Sprintf("HEAD responde com %q e o nonce de controle responde %d: o diretório .git está sendo servido como arquivo estático",
			alvoHead, cal.Nonce1),
		"url": base, "alvo": base,
		"cmds": []string{
			toolName + " -u " + base + " -hist -rate 20 -max 5000 -o loot/git/",
			"curl -s " + base + "config",
		}})

	if op.saida != "" {
		if err := os.MkdirAll(op.saida, 0o755); err != nil {
			return false, err.Error()
		}
		os.WriteFile(filepath.Join(op.saida, "HEAD"), []byte(seSim(cal.HeadRef != "", "ref: "+cal.HeadRef+"\n", cal.HeadSha+"\n")), 0o644)
	}

	arm := novoArmazem(c, op.saida, op.max)
	d := novoDump(op, c, arm)
	d.cal = cal

	d.metadados()
	d.gravarRefs()
	d.carregarPacks()
	if op.dsstore {
		d.varrerDSStore()
	}
	if op.svn {
		d.varrerSVN()
	}

	sem := d.sementes()
	if len(sem) == 0 && d.ix == nil {
		fmt.Fprintf(os.Stderr, "\n%s: nenhuma semente — nem refs, nem reflog, nem índice.\n", toolName)
	}
	if d.ix != nil {
		saida("índice   : DIRC v%d · %d entradas · trailer SHA-1 %s%s\n", d.ix.Versao, len(d.ix.Entradas),
			seSim(d.ix.TrailerOK, "confere", "NÃO confere"),
			seSim(len(d.ix.ArvoresTREE) > 0, fmt.Sprintf(" · extensão TREE com %d árvores", len(d.ix.ArvoresTREE)), ""))
	}

	d.andarCommits(sem)
	d.limparProgresso()

	if len(d.commits) == 0 && len(d.packs) == 0 {
		d.tentarIndiceParaMedir()
		if d.declararEmpacotado(base) {
			d.cobertura(base, "cego")
			d.relatorioFinal(base)
			return false, "dump vazio: o repositório existe e está empacotado"
		}
	}

	d.expandirArvores()
	d.limparProgresso()
	d.varrerIndice()
	d.limparProgresso()

	d.emitirCommits()
	d.emitirUsuarios()
	d.emitirSegredos()
	d.emitirLoot()

	if op.saida != "" && (len(d.commits) > 0 || d.arqTotais > 0) {
		emit("finding", evt{"ftype": "git-fonte-reconstruida", "sev": "high",
			"title": "código-fonte reconstruído a partir do .git exposto",
			"detail": fmt.Sprintf("%d arquivos materializados / %d commits / %d refs; cada objeto teve o SHA-1 recalculado e conferido com o endereço de onde veio",
				d.materia, len(d.commits), len(d.refs)),
			"alvo": op.saida, "url": base,
			"cmds": []string{
				"git --git-dir=" + op.saida + " log --all --stat",
				"grep -rIn -e password -e secret -e token " + filepath.Join(op.saida, "arvore"),
			}})
	}

	oraculo := "valido"
	if d.pararAgora() || d.arm.tetoBatido {
		oraculo = "cego"
	}
	d.cobertura(base, oraculo)
	d.relatorioFinal(base)

	if interrompido.Load() {
		return false, "interrompido pelo operador"
	}
	if c.parou() {
		return false, "o alvo respondeu 429/503 três vezes seguidas: cobertura incompleta"
	}
	return true, ""
}

func relatarTLS(c *cliente) {
	if nota := c.notaTLS(); nota != "" {
		saida("tls      : %s\n", nota)
	}
}

func naoTestadoNaParada(op *opcoes, base string) []string {
	out := []string{
		"a árvore, o histórico, o reflog e todo objeto: a execução parou antes da primeira requisição de objeto",
	}
	if op.svn {
		out = append(out, ".svn (-svn pedido): não foi buscado porque a execução parou no controle")
	}
	if op.dsstore {
		out = append(out, ".DS_Store (-dsstore pedido): não foi buscado porque a execução parou no controle")
	}
	out = append(out, "OUTROS prefixos: gitdump não descobre onde o .git está. "+
		"Um /app/.git/, /old/.git/ ou /backup/.git/ continuaria de pé — quem procura isso é o dirfuzz")
	return out
}

func seSim(b bool, a, z string) string {
	if b {
		return a
	}
	return z
}

func saida(f string, a ...any) {
	if jsonOut {
		return
	}
	fmt.Printf(f, a...)
}

func uso() {
	fmt.Fprintf(os.Stderr, `%s — .git exposto no docroot vira código-fonte: a árvore, o histórico e o
segredo que apagaram no commit seguinte.

uso:
  gitdump -u http://alvo.lab/.git/ -o loot/git-alvo/
  gitdump -u https://app.exemplo.com -hist -rate 20 -max 5000 -json > git.ndjson
  gitdump -u http://10.10.10.5/backup/.git/ -pack pack-9c1f0e7b3a5d2f84c6b0e1d9a7f3c2b48e6d0a15.pack -hist -v
  gitdump -u https://portal.exemplo.com -seg -hist -H 'Cookie: PHPSESSID=8f2c…' -rate 10
  gitdump -u http://alvo.lab/ -dsstore -svn      (metafiles vizinhos, cobertura parcial declarada)

a prova: o nome de um objeto Git É o SHA-1 de "<tipo> <tamanho>\0<conteúdo>".
         Nada é emitido sem esse digest bater com o endereço de onde o objeto veio.
o controle: nonce de 16 hex em duas profundidades, forma de HEAD/config e prova de
         zlib no primeiro objeto — falhou qualquer um, a ferramenta PARA e diz por quê.

flags:
`, toolName)
	flag.PrintDefaults()
	fmt.Fprintf(os.Stderr, `
freio: -rate nasce em 20 req/s e 20 é TETO. Só GET e HEAD; nada é escrito no alvo;
       três 429/503 seguidos encerram a corrida. Todo `+"`cred`"+` sai com valid:false —
       a ferramenta nunca autentica com o que achou.
`)
}

func (d *dump) declararEmpacotado(base string) bool {
	_, tent, obt, _ := d.arm.resumo()
	if obt > 0 || len(d.packs) > 0 {
		return false
	}
	if tent < 1 {
		return false
	}
	citados := len(d.citados)
	det := fmt.Sprintf("0 de %d objetos soltos responderam (%d × 404). "+
		"O .git/index e o packed-refs estão íntegros — o repositório EXISTE e está EMPACOTADO. "+
		"objects/info/packs → ausente. A árvore não foi reconstruída, e isto NÃO significa repositório vazio.",
		citados, tent)
	cmds := []string{
		"curl -s " + base + "objects/pack/            # dirlisting, quando houver",
		"curl -s " + base + "objects/info/packs",
		"curl -s " + base + "objects/info/alternates",
		toolName + " -u " + base + " -hist -pack pack-<40hex>.pack",
	}
	fmt.Fprintf(os.Stderr, "\nDUMP VAZIO: %s\n", det)
	fmt.Fprintf(os.Stderr, "      Ache o nome do pack e repita com -pack:\n")
	for _, c := range cmds {
		fmt.Fprintf(os.Stderr, "        %s\n", c)
	}
	emit("finding", evt{"ftype": "git-repo-empacotado", "sev": "info",
		"title":  "repositório existe e está empacotado: objetos soltos não respondem",
		"detail": det, "url": base, "alvo": base, "cmds": cmds})
	d.empacado = true
	d.naoTestado("árvore e histórico: repositório empacotado e o nome do packfile não foi descoberto")
	d.cego("packfile")
	return true
}

func (d *dump) tentarIndiceParaMedir() {
	if d.ix == nil {
		return
	}
	n := 0
	for _, e := range d.ix.Entradas {
		if n >= 20 {
			break
		}
		d.citar(e.Hash, "blob")
		if _, _, _, err := d.arm.obter(e.Hash); err == nil {
			return
		}
		n++
	}
}

func (d *dump) expandirArvores() {
	var alvos []*commit
	head := d.commitDeHEAD()
	materializar := map[string]bool{}
	if head != nil {
		alvos = append(alvos, head)
		materializar[head.Hash] = true
	}
	if d.op.hist {
		for _, h := range d.ordemCom {
			c := d.commits[h]
			if head != nil && c.Hash == head.Hash {
				continue
			}
			alvos = append(alvos, c)
			if c.Alcance != "parent" {
				materializar[c.Hash] = true
			}
		}
	}
	for _, c := range alvos {
		if d.pararAgora() {
			break
		}
		arquivos := d.arquivosDo(c)
		d.varrerCommit(c, arquivos, materializar[c.Hash])
	}
	if d.op.saida == "" {
		return
	}
	for _, ag := range d.segredos {
		if ag.primeiro == nil || materializar[ag.primeiro.Hash] {
			continue
		}
		materializar[ag.primeiro.Hash] = true
		if arq, ok := d.arqPorCom[ag.primeiro.Hash]; ok {
			d.varrerCommit(ag.primeiro, arq, true)
		}
	}
}

func (d *dump) commitDeHEAD() *commit {
	nomes := []string{}
	if d.cal.HeadRef != "" {
		nomes = append(nomes, d.cal.HeadRef)
	}
	nomes = append(nomes, "HEAD", "refs/heads/main", "refs/heads/master")
	for _, n := range nomes {
		if sha, ok := d.refs[n]; ok {
			if c, ok := d.commits[sha]; ok {
				return c
			}
		}
	}
	for _, h := range d.ordemCom {
		if d.commits[h].Alcance == "ref" {
			return d.commits[h]
		}
	}
	return nil
}

func (d *dump) varrerIndice() {
	if d.ix == nil || len(d.ix.Entradas) == 0 {
		return
	}
	ents := d.ix.Entradas
	emParalelo(ents, d.op.conc, func(e entradaIndex) struct{} {
		if d.pararAgora() {
			return struct{}{}
		}
		d.citar(e.Hash, "blob")
		_, dados, _, err := d.arm.obter(e.Hash)
		if err != nil {
			return struct{}{}
		}
		d.mu.Lock()
		_, ja := d.cacheSeg[e.Hash]
		d.mu.Unlock()
		if !ja {
			ach := varrerSegredos(e.Caminho, dados)
			d.mu.Lock()
			d.cacheSeg[e.Hash] = ach
			d.mu.Unlock()
		}
		if d.op.saida != "" {
			d.escreverArquivoIndice(e.Caminho, dados)
		}
		return struct{}{}
	})
	d.mu.Lock()
	if d.segPorCom["indice"] == nil {
		d.segPorCom["indice"] = map[string]bool{}
	}
	for _, e := range ents {
		for _, a := range d.cacheSeg[e.Hash] {
			k := chaveSegredo(a, e.Caminho)
			d.segPorCom["indice"][k] = true
			if _, ok := d.segredos[k]; !ok {
				d.segredos[k] = &segAgg{ach: a, caminho: e.Caminho, commits: map[string]bool{"indice": true}}
			} else {
				d.segredos[k].commits["indice"] = true
			}
		}
	}
	d.mu.Unlock()
}

func (d *dump) escreverArquivoIndice(p string, dados []byte) {
	limpo := filepath.Clean("/" + p)[1:]
	if limpo == "" || strings.HasPrefix(limpo, "..") {
		return
	}
	dst := filepath.Join(d.op.saida, "arvore", "indice", filepath.FromSlash(limpo))
	if os.MkdirAll(filepath.Dir(dst), 0o755) != nil {
		return
	}
	if os.WriteFile(dst, dados, 0o644) == nil {
		d.mu.Lock()
		d.materia++
		d.mu.Unlock()
	}
}

func (d *dump) alcancadosPorRef() map[string]bool {
	vis := map[string]bool{}
	var pilha []string
	for _, h := range d.ordemCom {
		if d.commits[h].Alcance == "ref" {
			pilha = append(pilha, h)
		}
	}
	for len(pilha) > 0 {
		h := pilha[len(pilha)-1]
		pilha = pilha[:len(pilha)-1]
		if vis[h] {
			continue
		}
		vis[h] = true
		if c, ok := d.commits[h]; ok {
			pilha = append(pilha, c.Parents...)
		}
	}
	return vis
}

func (d *dump) emitirCommits() {
	ordenados := d.commitsOrdenados()
	porRef := d.alcancadosPorRef()
	for _, c := range ordenados {
		e := evt{"hash": c.Hash, "tree": c.Tree, "author": c.Autor, "email": c.Email,
			"msg": c.Msg, "alcance": c.Alcance}
		if len(c.Parents) > 0 {
			e["parent"] = c.Parents
		}
		if !c.Data.IsZero() {
			e["date"] = c.Data.Format(time.RFC3339)
		}
		if len(c.Refs) > 0 {
			e["refs"] = c.Refs
		}
		if c.NArq > 0 {
			e["arquivos"] = c.NArq
		}
		emit("commit", e)
		if (c.Alcance == "reflog" || c.Alcance == "pack") && !porRef[c.Hash] {
			emit("finding", evt{"ftype": "git-commit-nao-referenciado", "sev": "med",
				"title": "commit não referenciado alcançado: " + curto(c.Hash),
				"detail": fmt.Sprintf("nenhum ref aponta para %s; ele apareceu por %s (%s <%s>, %q). "+
					"É o que sobra de um --amend ou de um reset --hard: o conteúdo que alguém achou que tinha apagado",
					curto(c.Hash), c.Alcance, c.Autor, c.Email, c.Msg),
				"alvo": c.Hash})
		}
	}
}

func (d *dump) commitsOrdenados() []*commit {
	out := make([]*commit, 0, len(d.commits))
	for _, h := range d.ordemCom {
		out = append(out, d.commits[h])
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Data.After(out[j].Data) })
	return out
}

func (d *dump) emitirUsuarios() {
	emails := make([]string, 0, len(d.usuarios))
	for e := range d.usuarios {
		emails = append(emails, e)
	}
	sort.Strings(emails)
	for _, e := range emails {
		ev := evt{"user": d.usuarios[e], "source": "gitdump-commit", "email": e}
		if i := strings.LastIndex(e, "@"); i > 0 {
			ev["domain"] = e[i+1:]
		}
		emit("user", ev)
	}
}

func (d *dump) emitirSegredos() {
	head := d.commitDeHEAD()
	var emHEAD map[string]bool
	if head != nil {
		emHEAD = d.segPorCom[head.Hash]
	}
	chaves := make([]string, 0, len(d.segredos))
	for k := range d.segredos {
		chaves = append(chaves, k)
	}
	sort.Strings(chaves)
	for _, k := range chaves {
		ag := d.segredos[k]
		presente := emHEAD[k]
		removedores := d.quemRemoveu(k)
		sev := "crit"
		situacao := "AUSENTE em HEAD — foi removido depois, e é exatamente por isso que só o histórico o entrega"
		if presente {
			sev = "high"
			situacao = "presente também em HEAD"
		}
		comCurto := "índice"
		autor, data := "", ""
		if ag.primeiro != nil {
			comCurto = curto(ag.primeiro.Hash)
			autor = fmt.Sprintf("%s <%s>", ag.primeiro.Autor, ag.primeiro.Email)
			if !ag.primeiro.Data.IsZero() {
				data = ag.primeiro.Data.Format("2006-01-02")
			}
		}
		det := fmt.Sprintf("%s (%s) em %s, revisão %s", ag.ach.Tipo, ag.ach.Servico, ag.caminho, comCurto)
		if autor != "" {
			det += fmt.Sprintf(", entrou por %s em %s", autor, data)
		}
		det += "; " + situacao
		if len(removedores) > 0 {
			det += "; removido em " + strings.Join(removedores, ", ")
		}
		det += fmt.Sprintf("; valor %s (íntegro no -o/-json, nunca no terminal)", mascarar(ag.ach.Valor))
		emit("finding", evt{"ftype": "git-segredo-historico", "sev": sev,
			"title":  "segredo no histórico do repositório: " + ag.caminho,
			"detail": det,
			"alvo":   ag.caminho + "@" + comCurto,
			"cmds":   d.cmdsDoSegredo(ag)})

		usuario := ag.ach.Usuario
		if usuario == "" {
			usuario = ag.ach.Chave
		}
		if usuario == "" {
			usuario = ag.ach.Tipo
		}
		tipo := "password"
		if strings.Contains(ag.ach.Tipo, "chave") || strings.Contains(ag.ach.Tipo, "token") ||
			ag.ach.Tipo == "jwt" || ag.ach.Servico == "aws" || ag.ach.Servico == "flask" {
			tipo = "key"
		}
		emit("cred", evt{"user": usuario, "secret": ag.ach.Valor, "type": tipo,
			"service": ag.ach.Servico, "valid": false,
			"source": fmt.Sprintf("gitdump:%s:%s", comCurto, ag.caminho)})
	}
}

func (d *dump) cmdsDoSegredo(ag *segAgg) []string {
	switch ag.ach.Servico {
	case "flask":
		return []string{"flasksigcrack -forjar -secret '" + ag.ach.Valor + "' -cookie '<cookie de sessão>'"}
	case "aws":
		return []string{"awsreq -ak '" + ag.ach.Valor + "' -sk '<secret>' -region us-east-1 sts get-caller-identity"}
	case "jwt":
		return []string{"jwtprobe -t '<token>' -secret '" + ag.ach.Valor + "'"}
	case "mysql":
		return []string{"mysqlbrute -h <host> -u '" + ag.ach.Usuario + "' -p '" + ag.ach.Valor + "'"}
	case "hash":
		return []string{"hashcrack -hash '" + ag.ach.Valor + "' -w /usr/share/wordlists/rockyou.txt"}
	}
	return nil
}

func (d *dump) quemRemoveu(k string) []string {
	var out []string
	for _, h := range d.ordemCom {
		c := d.commits[h]
		if d.segPorCom[c.Hash] == nil || d.segPorCom[c.Hash][k] {
			continue
		}
		for _, p := range c.Parents {
			if d.segPorCom[p] != nil && d.segPorCom[p][k] {
				out = append(out, curto(c.Hash))
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

func (d *dump) emitirLoot() {
	head := d.commitDeHEAD()
	interessantes := map[string]string{}
	if head != nil {
		for p, h := range d.arqPorCom[head.Hash] {
			if interessante(p) || len(d.cacheSeg[h]) > 0 {
				interessantes[p] = h
			}
		}
	}
	if d.ix != nil {
		for _, e := range d.ix.Entradas {
			if interessante(e.Caminho) || len(d.cacheSeg[e.Hash]) > 0 {
				if _, ok := interessantes[e.Caminho]; !ok {
					interessantes[e.Caminho] = e.Hash
				}
			}
		}
	}
	caminhos := make([]string, 0, len(interessantes))
	for p := range interessantes {
		caminhos = append(caminhos, p)
	}
	sort.Strings(caminhos)
	for _, p := range caminhos {
		h := interessantes[p]
		_, dados, _, err := d.arm.obter(h)
		if err != nil {
			continue
		}
		ev := evt{"key": "git:" + p, "bytes": len(dados),
			"preview": previa(dados, 200), "url": d.c.url("objects/" + h[:2] + "/" + h[2:])}
		if d.op.saida != "" && head != nil {
			ev["path"] = filepath.Join(d.op.saida, "arvore", curto(head.Hash), filepath.FromSlash(p))
		}
		emit("loot", ev)
		d.loots++
	}
	if d.op.saida != "" {
		emit("loot", evt{"path": d.op.saida, "key": "git:arvore",
			"bytes": d.arqTotais, "preview": fmt.Sprintf("%d arquivos materializados de %d commits", d.materia, len(d.commits))})
	}
}

func (d *dump) cobertura(base, oraculo string) {
	falt := d.arm.faltantes()
	citados := len(d.citados)
	baixados, _, _, _ := d.arm.resumo()
	cegos := append([]string{}, d.cegos...)
	amostra := make([]string, 0, len(falt))
	for h := range falt {
		amostra = append(amostra, h)
	}
	sort.Strings(amostra)
	for i, h := range amostra {
		if i >= 20 {
			break
		}
		cegos = append(cegos, "objeto:"+h)
	}
	paisFaltando := 0
	for _, h := range d.ordemCom {
		for _, p := range d.commits[h].Parents {
			if _, ok := d.commits[p]; !ok {
				paisFaltando++
				cegos = append(cegos, "parent:"+p)
			}
		}
	}
	motivos := append([]string{}, d.naoTest...)
	if paisFaltando > 0 {
		motivos = append(motivos, fmt.Sprintf("%d commits citados como parent não foram obtidos: a mineração é INCOMPLETA sobre um intervalo desconhecido do histórico", paisFaltando))
	}
	if !d.op.hist {
		motivos = append(motivos, "sem -hist: só a árvore de HEAD foi varrida; o segredo removido no commit seguinte NÃO foi procurado")
		cegos = append(cegos, "histórico")
	}
	if d.arm.tetoBatido {
		motivos = append(motivos, fmt.Sprintf("-max %d atingido: o BFS parou antes de fechar o grafo", d.op.max))
	}
	if d.c.parou() {
		motivos = append(motivos, "três 429/503 seguidos: a corrida foi interrompida — rate limit é ausência de teste")
	}
	if len(motivos) == 0 {
		motivos = append(motivos, "nada ficou de fora do que esta execução se propôs a alcançar")
	}
	if len(cegos) == 0 {
		cegos = []string{}
	}
	emit("cobertura", evt{"alvo": base, "testados": baixados,
		"nao_testados": len(falt) + paisFaltando, "cegos": cegos,
		"motivo": strings.Join(motivos, " | "), "oraculo": oraculo})
	if len(falt) > 0 || paisFaltando > 0 {
		emit("finding", evt{"ftype": "git-dump-parcial", "sev": "info",
			"title": "dump parcial: nem todo objeto citado foi obtido",
			"detail": fmt.Sprintf("%d de %d objetos citados vieram (%.1f%%); %d faltando, %d deles commits-pai. %s",
				baixados, citados, pct(baixados, citados), len(falt), paisFaltando, strings.Join(motivos, " | ")),
			"alvo": base, "url": base})
	}
}

func pct(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) * 100 / float64(b)
}
