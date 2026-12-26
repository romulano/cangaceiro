package main

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type dump struct {
	op  *opcoes
	c   *cliente
	arm *armazem
	cal *calibragem

	mu        sync.Mutex
	commits   map[string]*commit
	ordemCom  []string
	refs      map[string]string
	refOrdem  []string
	reflog    []linhaReflog
	ix        *indexGit
	packs     []*packFile
	citados   map[string]string
	segredos  map[string]*segAgg
	usuarios  map[string]string
	arqPorCom map[string]map[string]string
	segPorCom map[string]map[string]bool
	cacheSeg  map[string][]achadoSegredo
	submods   []string
	lfs       []string
	cifrados  []string
	naoTest   []string
	cegos     []string
	loots     int
	arqTotais int
	materia   int
	progresso time.Time
	empacado  bool
}

type segAgg struct {
	ach      achadoSegredo
	caminho  string
	commits  map[string]bool
	primeiro *commit
}

type parArv struct {
	hash    string
	caminho string
}

func novoDump(op *opcoes, c *cliente, arm *armazem) *dump {
	return &dump{op: op, c: c, arm: arm,
		commits: map[string]*commit{}, refs: map[string]string{},
		citados: map[string]string{}, segredos: map[string]*segAgg{},
		usuarios: map[string]string{}, arqPorCom: map[string]map[string]string{},
		segPorCom: map[string]map[string]bool{}, cacheSeg: map[string][]achadoSegredo{}}
}

func (d *dump) citar(hash, tipo string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.citados[hash]; !ok {
		d.citados[hash] = tipo
	}
}

func (d *dump) cego(s string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, v := range d.cegos {
		if v == s {
			return
		}
	}
	d.cegos = append(d.cegos, s)
}

func (d *dump) naoTestado(s string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, v := range d.naoTest {
		if v == s {
			return
		}
	}
	d.naoTest = append(d.naoTest, s)
}

func (d *dump) metadados() {
	pegar := func(rel string) *resposta {
		r, err := d.c.get(rel)
		if err != nil {
			return nil
		}
		emitHTTP(r)
		if d.op.saida != "" && r.ok() && len(r.corpo) > 0 {
			p := filepath.Join(d.op.saida, filepath.FromSlash(rel))
			os.MkdirAll(filepath.Dir(p), 0o755)
			os.WriteFile(p, r.corpo, 0o644)
		}
		return r
	}

	if r := pegar("index"); r != nil && r.ok() {
		ix, err := parseIndex(r.corpo)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: .git/index veio, mas não parseia: %v\n", toolName, err)
			d.naoTestado(".git/index: presente e ilegível (" + err.Error() + ")")
		} else {
			d.ix = ix
		}
	} else {
		d.naoTestado(".git/index: ausente — as sementes vêm só de refs e reflog")
	}

	if r := pegar("packed-refs"); r != nil && r.ok() && !pareceHTML(r.corpo) {
		for nome, sha := range parsePackedRefs(string(r.corpo)) {
			d.addRef(nome, sha)
		}
	}
	if r := pegar("info/refs"); r != nil && r.ok() && !pareceHTML(r.corpo) {
		for nome, sha := range parseInfoRefs(string(r.corpo)) {
			d.addRef(nome, sha)
		}
	}
	if d.cal.HeadRef != "" {
		if r := pegar(d.cal.HeadRef); r != nil && r.ok() {
			s := strings.ToLower(strings.TrimSpace(string(r.corpo)))
			if ehHash(s) {
				d.addRef(d.cal.HeadRef, s)
			}
		}
	}
	if d.cal.HeadSha != "" {
		d.addRef("HEAD", d.cal.HeadSha)
	}
	for _, ref := range refsCandidatos {
		if _, ok := d.refs[ref]; ok {
			continue
		}
		r := pegar(ref)
		if r == nil || !r.ok() {
			continue
		}
		s := strings.ToLower(strings.TrimSpace(string(r.corpo)))
		if i := strings.IndexAny(s, " \t\n"); i > 0 {
			s = s[:i]
		}
		if ehHash(s) {
			d.addRef(ref, s)
		}
	}

	if r := pegar("logs/HEAD"); r != nil && r.ok() && !pareceHTML(r.corpo) {
		d.reflog = parseReflog(string(r.corpo))
		if len(d.reflog) == 0 {
			d.naoTestado("logs/HEAD: respondeu " + fmt.Sprint(r.status) + " e não parseia como reflog")
		}
	} else {
		st := "sem resposta"
		if r != nil {
			st = fmt.Sprint(r.status)
		}
		d.naoTestado("reflog indisponível (logs/HEAD: " + st + "): commit não referenciado não foi procurado")
		d.cego("reflog")
	}
	for ref := range d.refs {
		if !strings.HasPrefix(ref, "refs/heads/") {
			continue
		}
		if r := pegar("logs/" + ref); r != nil && r.ok() && !pareceHTML(r.corpo) {
			d.reflog = append(d.reflog, parseReflog(string(r.corpo))...)
		}
	}

	if r := pegar("objects/info/alternates"); r != nil && r.ok() && len(r.corpo) > 0 && !pareceHTML(r.corpo) {
		alt := strings.TrimSpace(string(r.corpo))
		d.naoTestado("objects/info/alternates aponta para " + previa([]byte(alt), 120) +
			" — NÃO seguido: sair do prefixo autorizado por conta própria é escapar de escopo")
		d.cego("alternates")
	}
	pegar("COMMIT_EDITMSG")
	pegar("description")
	pegar("info/exclude")
}

func (d *dump) gravarRefs() {
	if d.op.saida == "" {
		return
	}
	os.MkdirAll(filepath.Join(d.op.saida, "refs", "heads"), 0o755)
	os.MkdirAll(filepath.Join(d.op.saida, "objects"), 0o755)
	for _, nome := range d.refOrdem {
		if !strings.HasPrefix(nome, "refs/") || strings.ContainsAny(nome, "^*?") {
			continue
		}
		x := path.Clean("/" + nome)[1:]
		if x == "" || strings.HasPrefix(x, "..") {
			continue
		}
		p := filepath.Join(d.op.saida, filepath.FromSlash(x))
		if os.MkdirAll(filepath.Dir(p), 0o755) != nil {
			continue
		}
		os.WriteFile(p, []byte(d.refs[nome]+"\n"), 0o644)
	}
}

func (d *dump) addRef(nome, sha string) {
	if !ehHash(sha) {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.refs[nome]; ok {
		return
	}
	d.refs[nome] = sha
	d.refOrdem = append(d.refOrdem, nome)
}

func (d *dump) carregarPacks() {
	nomes := map[string]bool{}
	r, err := d.c.get("objects/info/packs")
	if err == nil {
		emitHTTP(r)
		if r.ok() && !pareceHTML(r.corpo) {
			for _, n := range parseInfoPacks(string(r.corpo)) {
				nomes[n] = true
			}
		}
	}
	for _, p := range d.op.packs {
		nomes[normalizarPack(p)] = true
	}
	lista := make([]string, 0, len(nomes))
	for n := range nomes {
		lista = append(lista, n)
	}
	sort.Strings(lista)
	for _, n := range lista {
		p, err := d.abrirPack(n)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: pack %s: %v\n", toolName, n, err)
			d.naoTestado("packfile " + n + ": " + err.Error())
			continue
		}
		d.packs = append(d.packs, p)
	}
	d.arm.packs = d.packs
	for _, p := range d.packs {
		p.Externo = func(sha string) (string, []byte, bool) {
			t, dados, _, err := d.arm.obter(sha)
			return t, dados, err == nil
		}
	}
}

func (d *dump) abrirPack(nome string) (*packFile, error) {
	relIdx := "objects/pack/" + nome + ".idx"
	relPack := "objects/pack/" + nome + ".pack"
	ri, err := d.c.get(relIdx)
	if err != nil {
		return nil, err
	}
	emitHTTP(ri)
	var idx *idxV2
	if ri.ok() && !pareceHTML(ri.corpo) {
		idx, err = parseIdx(ri.corpo)
		if err != nil {
			return nil, fmt.Errorf(".idx: %w", err)
		}
		if d.op.saida != "" {
			p := filepath.Join(d.op.saida, "objects", "pack", nome+".idx")
			os.MkdirAll(filepath.Dir(p), 0o755)
			os.WriteFile(p, ri.corpo, 0o644)
		}
	} else {
		return nil, fmt.Errorf(".idx respondeu %d — sem a tabela não há como endereçar o pack", ri.status)
	}

	usarRange := false
	var total int64
	if d.op.rangeMode != "off" {
		rr, err := d.c.getRange(relPack, 0, 7)
		if err == nil {
			emitHTTP(rr)
			if rr.status == 206 && strings.HasPrefix(string(rr.corpo), "PACK") {
				total = tamanhoDoContentRange(rr.hdr.Get("Content-Range"))
				usarRange = total > 0
			}
		}
		if d.op.rangeMode == "on" && !usarRange {
			return nil, fmt.Errorf("-range on: o alvo não honrou Range no .pack")
		}
	}
	if usarRange {
		fmt.Fprintf(os.Stderr, "%s: %s.pack (%d bytes) por Range — só as faixas necessárias\n",
			toolName, nome, total)
		return novoPack(nome, idx, &fonteRange{c: d.c, rel: relPack, nm: nome, total: total}), nil
	}
	rp, err := d.c.get(relPack)
	if err != nil {
		return nil, err
	}
	emitHTTP(rp)
	if !rp.ok() {
		return nil, fmt.Errorf(".pack respondeu %d", rp.status)
	}
	if !strings.HasPrefix(string(rp.corpo), "PACK") {
		return nil, fmt.Errorf(".pack não começa com \"PACK\" (%s)", previa(rp.corpo, 40))
	}
	if d.op.saida != "" {
		p := filepath.Join(d.op.saida, "objects", "pack", nome+".pack")
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, rp.corpo, 0o644)
	}
	return novoPack(nome, idx, &fonteMem{b: rp.corpo, nm: nome}), nil
}

func tamanhoDoContentRange(v string) int64 {
	i := strings.LastIndex(v, "/")
	if i < 0 {
		return 0
	}
	var n int64
	_, err := fmt.Sscanf(v[i+1:], "%d", &n)
	if err != nil {
		return 0
	}
	return n
}

func (d *dump) sementes() []semente {
	var out []semente
	vistos := map[string]bool{}
	add := func(h, origem, alcance string) {
		h = strings.ToLower(h)
		if !ehHash(h) || h == "0000000000000000000000000000000000000000" || vistos[h+origem] {
			return
		}
		vistos[h+origem] = true
		out = append(out, semente{Hash: h, Origem: origem, Alcance: alcance})
	}
	for _, nome := range d.refOrdem {
		add(d.refs[nome], nome, "ref")
	}
	for _, l := range d.reflog {
		add(l.Novo, "reflog:"+l.Msg, "reflog")
		add(l.Antigo, "reflog:"+l.Msg, "reflog")
	}
	if d.ix != nil {
		for _, a := range d.ix.ArvoresTREE {
			add(a, "index:TREE", "index-tree")
		}
	}
	if d.op.hist {
		for _, p := range d.packs {
			for _, s := range p.Shas() {
				add(s, "pack:"+p.Nome, "pack")
			}
		}
	}
	return out
}

func (d *dump) andarCommits(sementes []semente) {
	fila := sementes
	visto := map[string]bool{}
	for len(fila) > 0 {
		var prox []semente
		lote := make([]semente, 0, len(fila))
		for _, s := range fila {
			if visto[s.Hash] {
				if c, ok := d.commits[s.Hash]; ok && s.Alcance == "ref" && c.Alcance != "ref" {
					c.Alcance = "ref"
					c.Refs = append(c.Refs, s.Origem)
				}
				continue
			}
			visto[s.Hash] = true
			lote = append(lote, s)
		}
		if len(lote) == 0 {
			return
		}
		res := emParalelo(lote, d.op.conc, func(s semente) *commit {
			d.citar(s.Hash, "")
			tipo, dados, _, err := d.arm.obter(s.Hash)
			if err != nil {
				return nil
			}
			switch tipo {
			case "commit":
				c, err := parseCommit(s.Hash, dados)
				if err != nil {
					return nil
				}
				c.Alcance = s.Alcance
				if s.Alcance == "ref" {
					c.Refs = []string{s.Origem}
				}
				return c
			case "tag":
				alvo, _ := parseTag(dados)
				if ehHash(alvo) {
					d.mu.Lock()
					prox = append(prox, semente{Hash: alvo, Origem: s.Origem, Alcance: s.Alcance})
					d.mu.Unlock()
				}
			}
			return nil
		})
		for _, c := range res {
			if c == nil {
				continue
			}
			d.mu.Lock()
			if _, ok := d.commits[c.Hash]; !ok {
				d.commits[c.Hash] = c
				d.ordemCom = append(d.ordemCom, c.Hash)
				if c.Email != "" {
					d.usuarios[c.Email] = c.Autor
				}
				if c.CEmail != "" {
					if _, ok := d.usuarios[c.CEmail]; !ok {
						d.usuarios[c.CEmail] = c.Comitou
					}
				}
			}
			d.mu.Unlock()
			if d.op.hist {
				for _, p := range c.Parents {
					prox = append(prox, semente{Hash: p, Origem: "parent:" + curto(c.Hash), Alcance: "parent"})
				}
			}
		}
		d.mostrarProgresso()
		if d.pararAgora() {
			return
		}
		fila = prox
	}
}

func (d *dump) pararAgora() bool {
	if d.c.parou() {
		return true
	}
	d.arm.mu.Lock()
	defer d.arm.mu.Unlock()
	return d.arm.max > 0 && d.arm.baixados >= d.arm.max
}

func (d *dump) arquivosDo(c *commit) map[string]string {
	arquivos := map[string]string{}
	nivel := []parArv{{hash: c.Tree, caminho: ""}}
	for len(nivel) > 0 && !d.pararAgora() {
		res := emParalelo(nivel, d.op.conc, func(p parArv) []entradaTree {
			d.citar(p.hash, "tree")
			tipo, dados, _, err := d.arm.obter(p.hash)
			if err != nil || tipo != "tree" {
				return nil
			}
			ents, err := parseTree(dados)
			if err != nil {
				return nil
			}
			return ents
		})
		var prox []parArv
		for i, ents := range res {
			base := nivel[i].caminho
			for _, e := range ents {
				full := e.Nome
				if base != "" {
					full = base + "/" + e.Nome
				}
				switch {
				case e.ehDir():
					prox = append(prox, parArv{hash: e.Hash, caminho: full})
				case e.ehSubmod():
					d.mu.Lock()
					d.submods = append(d.submods, full+" @ "+curto(e.Hash))
					d.mu.Unlock()
				default:
					arquivos[full] = e.Hash
					d.citar(e.Hash, "blob")
				}
			}
		}
		nivel = prox
		d.mostrarProgresso()
	}
	return arquivos
}

func (d *dump) varrerCommit(c *commit, arquivos map[string]string, materializar bool) {
	caminhos := make([]string, 0, len(arquivos))
	for p := range arquivos {
		caminhos = append(caminhos, p)
	}
	sort.Strings(caminhos)
	c.NArq = len(caminhos)

	emParalelo(caminhos, d.op.conc, func(p string) struct{} {
		h := arquivos[p]
		d.mu.Lock()
		_, jaVarrido := d.cacheSeg[h]
		d.mu.Unlock()
		_, dados, _, err := d.arm.obter(h)
		if err != nil {
			return struct{}{}
		}
		if !jaVarrido {
			var ach []achadoSegredo
			switch {
			case ponteiroLFS(dados):
				d.mu.Lock()
				d.lfs = append(d.lfs, p)
				d.mu.Unlock()
			case cifrado(dados):
				d.mu.Lock()
				d.cifrados = append(d.cifrados, p)
				d.mu.Unlock()
			default:
				ach = varrerSegredos(p, dados)
			}
			d.mu.Lock()
			d.cacheSeg[h] = ach
			d.mu.Unlock()
		}
		if materializar && d.op.saida != "" {
			d.escreverArquivo(c, p, dados)
		}
		return struct{}{}
	})

	d.mu.Lock()
	if d.segPorCom[c.Hash] == nil {
		d.segPorCom[c.Hash] = map[string]bool{}
	}
	for _, p := range caminhos {
		h := arquivos[p]
		for _, a := range d.cacheSeg[h] {
			k := chaveSegredo(a, p)
			d.segPorCom[c.Hash][k] = true
			ag, ok := d.segredos[k]
			if !ok {
				ag = &segAgg{ach: a, caminho: p, commits: map[string]bool{}}
				d.segredos[k] = ag
			}
			ag.commits[c.Hash] = true
			if ag.primeiro == nil || (!c.Data.IsZero() && c.Data.Before(ag.primeiro.Data)) {
				ag.primeiro = c
			}
		}
	}
	d.arqPorCom[c.Hash] = arquivos
	d.arqTotais += len(arquivos)
	d.mu.Unlock()
	d.mostrarProgresso()
}

func chaveSegredo(a achadoSegredo, caminho string) string {
	return a.Tipo + "\x00" + a.Valor + "\x00" + caminho
}

func (d *dump) escreverArquivo(c *commit, p string, dados []byte) {
	limpo := path.Clean("/" + p)[1:]
	if limpo == "" || strings.HasPrefix(limpo, "..") {
		return
	}
	dst := filepath.Join(d.op.saida, "arvore", curto(c.Hash), filepath.FromSlash(limpo))
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return
	}
	if os.WriteFile(dst, dados, 0o644) == nil {
		d.mu.Lock()
		d.materia++
		d.mu.Unlock()
	}
}

func (d *dump) mostrarProgresso() {
	if jsonOut && !d.op.verbose {
		return
	}
	d.mu.Lock()
	if time.Since(d.progresso) < 700*time.Millisecond {
		d.mu.Unlock()
		return
	}
	d.progresso = time.Now()
	citados := len(d.citados)
	d.mu.Unlock()
	baixados, _, _, _ := d.arm.resumo()
	_, _, _, rps := d.c.stats()
	faltando := len(d.arm.faltantes())
	fmt.Fprintf(os.Stderr, "\r%s: objetos %d/%d · %.1f req/s · faltando %d    ",
		toolName, baixados, citados, rps, faltando)
}

func (d *dump) limparProgresso() {
	if jsonOut && !d.op.verbose {
		return
	}
	fmt.Fprintf(os.Stderr, "\r%60s\r", "")
}

func emParalelo[T any, R any](itens []T, n int, fn func(T) R) []R {
	out := make([]R, len(itens))
	if n < 1 {
		n = 1
	}
	if n > len(itens) {
		n = len(itens)
	}
	if n == 0 {
		return out
	}
	ch := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < n; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range ch {
				out[i] = fn(itens[i])
			}
		}()
	}
	for i := range itens {
		ch <- i
	}
	close(ch)
	wg.Wait()
	return out
}
