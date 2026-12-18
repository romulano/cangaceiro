package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	toolName = "ghdork"
	versao   = "1.0"
)

type opcoes struct {
	chave    bool
	padroes  listaStr
	repos    listaStr
	projeto  string
	palavras listaStr
	org      string
	usuario  string
	ext      string
	arquivo  string
	lang     string
	max      int
	maxReq   int
	semVerif bool
	token    string
	saida    string
	c        int
	verbose  bool
	base     string
}

type listaStr []string

func (l *listaStr) String() string     { return strings.Join(*l, ",") }
func (l *listaStr) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	jsonW = bufio.NewWriter(os.Stdout)
	jsonEnc = json.NewEncoder(jsonW)
	os.Exit(rodar(os.Args[1:]))
}

func rodar(argv []string) int {
	o := &opcoes{base: apiBase}
	fs := flag.NewFlagSet(toolName, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { ajuda() }

	fs.BoolVar(&o.chave, "chave", false, "")
	fs.Var(&o.padroes, "padrao", "")
	fs.Var(&o.repos, "repo", "")
	fs.StringVar(&o.projeto, "projeto", "", "")
	fs.Var(&o.palavras, "palavra", "")
	fs.StringVar(&o.org, "org", "", "")
	fs.StringVar(&o.usuario, "user", "", "")
	fs.StringVar(&o.ext, "ext", "", "")
	fs.StringVar(&o.arquivo, "arquivo", "", "")
	fs.StringVar(&o.lang, "lang", "", "")
	fs.IntVar(&o.max, "max", 100, "")
	fs.IntVar(&o.maxReq, "max-req", 200, "")
	fs.BoolVar(&o.semVerif, "sem-verificar", false, "")
	fs.StringVar(&o.token, "token", "", "")
	fs.StringVar(&o.saida, "o", "", "")
	fs.IntVar(&o.c, "c", 4, "")
	fs.BoolVar(&o.verbose, "v", false, "")
	fs.StringVar(&o.base, "api", apiBase, "")
	fs.BoolVar(&jsonOut, "json", false, "")

	if err := fs.Parse(argv); err != nil {
		return 2
	}
	if len(fs.Args()) > 0 {
		fmt.Fprintf(os.Stderr, "%s: argumento solto %q — tudo aqui é flag\n\n", toolName, fs.Args()[0])
		ajuda()
		return 2
	}
	if !o.chave && len(o.padroes) == 0 && len(o.palavras) == 0 && o.projeto == "" && len(o.repos) == 0 {
		fmt.Fprintf(os.Stderr, "%s: nada a procurar. Use -chave, -padrao, -palavra, -projeto ou -repo.\n\n", toolName)
		ajuda()
		return 2
	}
	if o.max > tetoResultados {
		fmt.Fprintf(os.Stderr, "%s: -max %d passa do teto de %d que o GITHUB impõe por consulta.\n"+
			"Recuso em vez de rebaixar em silêncio: rebaixar calado faria você acreditar numa\n"+
			"cobertura que não houve. Use -max %d e estreite a consulta (-org, -repo, -ext).\n",
			toolName, o.max, tetoResultados, tetoResultados)
		return 2
	}

	emit("begin", evt{"v": 1, "argv": argv, "start": time.Now().UTC().Format(time.RFC3339)})
	t0 := time.Now()
	n, err := executar(o)
	if err != nil {
		fmt.Fprintln(os.Stderr, toolName+": "+err.Error())
		emit("end", evt{"ok": false, "count": jsonCount(), "dur_ms": int(time.Since(t0).Milliseconds()),
			"err": err.Error()})
		return 1
	}
	emit("end", evt{"ok": true, "count": jsonCount(), "dur_ms": int(time.Since(t0).Milliseconds()),
		"achados": n})
	return 0
}

type Achado struct {
	Padrao    string    `json:"padrao"`
	Provedor  string    `json:"provedor"`
	Familia   string    `json:"familia"`
	Valor     string    `json:"valor"`
	Impressao string    `json:"impressao"`
	Repo      string    `json:"repo"`
	Path      string    `json:"path"`
	Linha     int       `json:"linha"`
	Trecho    string    `json:"trecho"`
	URL       string    `json:"url"`
	Veredito  string    `json:"veredito"`
	Detalhe   string    `json:"detalhe"`
	Quando    time.Time `json:"quando"`
}

type checador interface {
	verificar(ctx context.Context, p Padrao, valor, contexto string) Resultado
}

type execucao struct {
	o         *opcoes
	cl        *cliente
	vf        checador
	ctx       context.Context
	extras    []Padrao
	mu        sync.Mutex
	achados   []Achado
	recusas   map[string]int
	naoTest   []string
	vistos    map[string]bool
	consultas int
	fatal     error
}

func executar(o *opcoes) (int, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		aviso("interrompido: encerrando e relatando o que NÃO foi procurado")
		cancel()
	}()

	tok, origem := tokenDoAmbiente(o.token)
	if tok == "" {
		aviso("SEM TOKEN: a busca de CÓDIGO do GitHub exige autenticação e vai falhar com 401.")
		aviso("            Só a busca por NOME de repositório funciona, a 10 req/min.")
		aviso("            Resolva com: gh auth login   (ou -token, ou $GITHUB_TOKEN)")
	} else if o.verbose {
		aviso("token: " + origem)
	}

	e := &execucao{
		o: o, ctx: ctx,
		cl:      novoCliente(tok, o.base, o.maxReq),
		vf:      novoVerificador(!o.semVerif),
		recusas: map[string]int{},
		vistos:  map[string]bool{},
	}
	if err := e.carregarPadroes(); err != nil {
		return 0, err
	}

	cab(o, tok != "")

	alvos := append([]string{}, o.repos...)
	var achadosNome []string

	for _, termo := range naoVazio(o.projeto) {
		rs, err := e.reposPorNome(termo)
		if err != nil {
			e.naoTestado("nome de repositório " + termo + ": " + err.Error())
			continue
		}
		for _, r := range rs {
			alvos = append(alvos, r.FullName)
		}
	}
	for _, termo := range o.palavras {
		rs, err := e.reposPorNome(termo)
		if err != nil {
			e.naoTestado("nome de repositório " + termo + ": " + err.Error())
			continue
		}
		for _, r := range rs {
			achadosNome = append(achadosNome, r.FullName)
		}
	}
	_ = achadosNome

	var consultas []string
	escopar := func(q string) []string {
		if len(alvos) == 0 {
			return []string{e.qualificar(q)}
		}
		var out []string
		for _, a := range alvos {
			out = append(out, "repo:"+a+" "+q)
		}
		return out
	}

	for _, p := range o.palavras {
		consultas = append(consultas, escopar(p+" in:file")...)
	}
	if o.chave {
		if len(alvos) == 0 {
			for _, p := range catalogo {
				for _, d := range p.Dorks {
					consultas = append(consultas, e.qualificar(d))
				}
			}
		} else {
			for _, a := range alvos {
				for _, d := range dorksDeAlvo(true) {
					consultas = append(consultas, "repo:"+a+" "+d)
				}
			}
		}
	}
	if len(e.extras) > 0 {
		if len(alvos) == 0 {
			for _, p := range e.extras {
				e.naoTestado("padrão " + p.Nome + ": sem -repo/-projeto/-palavra que case um " +
					"repositório, não há onde procurá-lo (a busca de código do GitHub não aceita regexp)")
			}
		} else if !o.chave {
			for _, a := range alvos {
				for _, d := range dorksDeAlvo(true) {
					consultas = append(consultas, "repo:"+a+" "+d)
				}
			}
		}
	}
	consultas = unicas(consultas)

	e.varrer(consultas)
	e.varrerAlvosDiretos(alvos)

	n, err := e.relatorio()
	if e.fatal != nil {
		return n, e.fatal
	}
	return n, err
}

func naoVazio(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

func unicas(qs []string) []string {
	visto := map[string]bool{}
	out := qs[:0]
	for _, q := range qs {
		if visto[q] {
			continue
		}
		visto[q] = true
		out = append(out, q)
	}
	return out
}

func dorksDeAlvo(chave bool) []string {
	if !chave {
		return []string{"filename:.env", "filename:config"}
	}
	return []string{
		"filename:.env", "filename:.npmrc", "filename:credentials",
		"api_key in:file", "secret in:file", "token in:file", "password in:file",
	}
}

func (e *execucao) qualificar(q string) string {
	var extra []string
	if e.o.org != "" {
		extra = append(extra, "org:"+e.o.org)
	}
	if e.o.usuario != "" {
		extra = append(extra, "user:"+e.o.usuario)
	}
	if e.o.ext != "" {
		extra = append(extra, "extension:"+e.o.ext)
	}
	if e.o.arquivo != "" {
		extra = append(extra, "filename:"+e.o.arquivo)
	}
	if e.o.lang != "" {
		extra = append(extra, "language:"+e.o.lang)
	}
	if len(extra) == 0 {
		return q
	}
	return q + " " + strings.Join(extra, " ")
}

func (e *execucao) carregarPadroes() error {
	for _, p := range e.o.padroes {
		expr := p
		if strings.HasPrefix(p, "@") {
			b, err := os.ReadFile(p[1:])
			if err != nil {
				return fmt.Errorf("-padrao %s: %w", p, err)
			}
			for _, l := range strings.Split(string(b), "\n") {
				l = strings.TrimSpace(l)
				if l == "" || strings.HasPrefix(l, "#") {
					continue
				}
				if err := e.addPadrao(l); err != nil {
					return err
				}
			}
			continue
		}
		if err := e.addPadrao(expr); err != nil {
			return err
		}
	}
	return nil
}

func (e *execucao) addPadrao(expr string) error {
	re, err := regexp.Compile(expr)
	if err != nil {
		return fmt.Errorf("-padrao %q não compila: %w", expr, err)
	}
	e.extras = append(e.extras, Padrao{
		Nome: "usuario", Provedor: "padrão do usuário", Familia: "usuario",
		Re: re, Verif: "",
	})
	return nil
}

func (e *execucao) reposPorNome(termo string) ([]Repo, error) {
	q := termo + " in:name"
	if e.o.org != "" {
		q += " org:" + e.o.org
	}
	if e.o.usuario != "" {
		q += " user:" + e.o.usuario
	}
	rs, total, err := e.cl.buscarRepo(e.ctx, q, e.o.max)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	e.consultas++
	e.mu.Unlock()
	linha(fmt.Sprintf("nome de repositório %q: %d de %d", termo, len(rs), total))
	for _, r := range rs {
		emit("repo", evt{"full_name": r.FullName, "url": r.HTMLURL, "stars": r.Stars,
			"fork": r.Fork, "pushed_at": r.Push, "origem": "in:name"})
		if e.o.verbose {
			linha(fmt.Sprintf("  %-45s %5d★  %s", r.FullName, r.Stars, r.Desc))
		}
	}
	if total > len(rs) {
		e.naoTestado(fmt.Sprintf("nome de repositório %q: %d de %d repositórios não foram olhados (teto -max)",
			termo, total-len(rs), total))
	}
	return rs, nil
}

func (e *execucao) varrer(consultas []string) {
	for _, q := range consultas {
		if e.ctx.Err() != nil {
			return
		}
		itens, total, err := e.cl.buscarCodigo(e.ctx, q, e.o.max)
		e.mu.Lock()
		e.consultas++
		e.mu.Unlock()
		if err != nil {
			if errors.Is(err, errTeto) {
				e.naoTestado("teto de -max-req atingido: as consultas restantes NÃO foram feitas")
				return
			}
			if errors.Is(err, errAuth) {
				e.fatal = err
				e.naoTestado("autenticação falhou: NENHUMA das consultas restantes foi feita")
				return
			}
			e.naoTestado("consulta " + q + ": " + err.Error())
			continue
		}
		linha(fmt.Sprintf("código %q: %d de %d arquivo(s)", q, len(itens), total))
		if total > len(itens) {
			e.naoTestado(fmt.Sprintf("consulta %q: %d de %d arquivos não foram lidos", q, total-len(itens), total))
		}
		e.lerArquivos(itens)
	}
}

func (e *execucao) varrerAlvosDiretos(alvos []string) {
	if len(alvos) == 0 || e.o.chave || len(e.o.palavras) > 0 {
		return
	}
	for _, a := range alvos {
		emit("repo", evt{"full_name": a, "origem": "-repo"})
		linha("repositório declarado: " + a)
	}
}

func (e *execucao) lerArquivos(itens []ItemCodigo) {
	sem := make(chan struct{}, e.o.c)
	var wg sync.WaitGroup
	for _, it := range itens {
		if e.ctx.Err() != nil {
			break
		}
		chave := it.Repo.FullName + "\x00" + it.Path
		e.mu.Lock()
		if e.vistos[chave] {
			e.mu.Unlock()
			continue
		}
		e.vistos[chave] = true
		e.mu.Unlock()

		wg.Add(1)
		sem <- struct{}{}
		go func(it ItemCodigo) {
			defer wg.Done()
			defer func() { <-sem }()
			ref := it.Repo.Default
			if ref == "" {
				ref = "HEAD"
			}
			b, err := e.cl.baixarArquivo(e.ctx, it.Repo.FullName, it.Path, ref)
			if err != nil {
				e.naoTestado(it.Repo.FullName + "/" + it.Path + ": " + err.Error())
				return
			}
			e.analisar(it, string(b))
		}(it)
	}
	wg.Wait()
}

func (e *execucao) analisar(it ItemCodigo, texto string) {
	for _, br := range casar(texto, e.extras) {
		if br.Recusa != nil {
			e.mu.Lock()
			e.recusas[br.Recusa.Motivo]++
			e.mu.Unlock()
			if e.o.verbose {
				aviso(fmt.Sprintf("recusado (%s) em %s/%s:%d — %s",
					br.Recusa.Motivo, it.Repo.FullName, it.Path, br.NumLin, br.Recusa.Detalhe))
			}
			continue
		}
		res := e.vf.verificar(e.ctx, br.Padrao, br.Valor, texto)

		if ctxCaminho := caminhoSuspeito(it.Path); ctxCaminho != "" && res.Veredito != VIVA {
			e.mu.Lock()
			e.recusas["caminho-de-teste-ou-exemplo"]++
			e.mu.Unlock()
			if e.o.verbose {
				aviso(fmt.Sprintf("recusado (caminho-de-teste-ou-exemplo) em %s/%s:%d — %s; veredito %s",
					it.Repo.FullName, it.Path, br.NumLin, ctxCaminho, res.Veredito))
			}
			emit("log", evt{"lvl": "info", "msg": fmt.Sprintf(
				"recusado por caminho (%s): %s/%s:%d — %s, e a verificação deu %s",
				br.Padrao.Provedor, it.Repo.FullName, it.Path, br.NumLin, ctxCaminho, res.Veredito)})
			continue
		}

		a := Achado{
			Padrao: br.Padrao.Nome, Provedor: br.Padrao.Provedor, Familia: br.Padrao.Familia,
			Valor: br.Valor, Impressao: impressao(br.Valor),
			Repo: it.Repo.FullName, Path: it.Path, Linha: br.NumLin,
			Trecho: br.Linha, URL: it.URL,
			Veredito: string(res.Veredito), Detalhe: res.Detalhe, Quando: time.Now().UTC(),
		}
		e.mu.Lock()
		e.achados = append(e.achados, a)
		e.mu.Unlock()
		imprimirAchado(a)
		emit("finding", evt{
			"ftype": "segredo-vazado", "sev": sevDe(res.Veredito, br.Padrao),
			"title": br.Padrao.Provedor + " em " + it.Repo.FullName,
			"url":   it.URL, "alvo": it.Repo.FullName + "/" + it.Path,
			"padrao": br.Padrao.Nome, "provedor": br.Padrao.Provedor,
			"valor": br.Valor, "impressao": a.Impressao,
			"linha": br.NumLin, "trecho": br.Linha,
			"veredito": string(res.Veredito), "detalhe": res.Detalhe,
		})
	}
}

func sevDe(v Veredito, p Padrao) string {
	switch v {
	case VIVA:
		return "crit"
	case MORTA:
		return "info"
	default:
		if p.Familia == "chave-privada" {
			return "high"
		}
		return "med"
	}
}

func (e *execucao) naoTestado(s string) {
	e.mu.Lock()
	e.naoTest = append(e.naoTest, s)
	e.mu.Unlock()
	emit("log", evt{"lvl": "warn", "msg": "não testado: " + s})
}

func decodeB64(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.ReplaceAll(s, "\n", ""))
}

func impressao(v string) string { return sha256hex([]byte(v))[:16] }

func aviso(s string) { fmt.Fprintln(os.Stderr, toolName+": "+s) }
