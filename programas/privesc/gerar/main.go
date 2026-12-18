package main

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	tarURL = "https://codeload.github.com/GTFOBins/GTFOBins.github.io/tar.gz/refs/heads/master"
	fonte  = "https://github.com/GTFOBins/GTFOBins.github.io (branch master)"
)

var contextos = []string{"sudo", "suid", "capabilities"}

var prioridade = map[string]int{
	"shell":                1,
	"privilege-escalation": 2,
	"command":              3,
	"inherit":              4,
	"library-load":         5,
	"file-write":           6,
	"file-read":            7,
}

const maxPorContexto = 3

type Tecnica struct {
	Fn   string `json:"fn"`
	Code string `json:"code"`
	Nota string `json:"nota,omitempty"`

	peso int
}

type Bin struct {
	Sudo []Tecnica `json:"sudo,omitempty"`
	Suid []Tecnica `json:"suid,omitempty"`
	Caps []Tecnica `json:"caps,omitempty"`
}

type Dataset struct {
	Fonte    string         `json:"fonte"`
	GeradoEm string         `json:"gerado_em"`
	Bins     map[string]Bin `json:"bins"`
}

func main() {
	tarPath := flag.String("tar", "", "usa um tarball local em vez de baixar")
	dst := flag.String("o", "gtfobins.json", "arquivo de saída (relativo ao diretório de onde se roda)")
	flag.Parse()

	arquivos, err := coletar(*tarPath)
	if err != nil {
		morrer("%v", err)
	}
	if len(arquivos) < 400 {
		morrer("só %d entradas em _gtfobins/ — o repositório mudou de layout?", len(arquivos))
	}

	ds := Dataset{Fonte: fonte, GeradoEm: time.Now().UTC().Format("2006-01-02"), Bins: map[string]Bin{}}
	apelidos := map[string]string{}
	var totalEntradas, porContexto, descartadas int

	for nome, conteudo := range arquivos {
		fm, ok := frontMatter(conteudo)
		if !ok {
			morrer("%s: front matter não delimitado por ---", nome)
		}
		raiz := parseYAML(fm)
		if alvo := raiz.str("alias"); alvo != "" {
			apelidos[nome] = alvo
			continue
		}
		funcs := raiz.get("functions")
		if funcs == nil {
			continue
		}

		bin := Bin{}
		for _, fn := range funcs.order {
			lista := funcs.m[fn]
			for _, item := range lista.seq {
				totalEntradas++
				peso, querido := prioridade[fn]
				ctxs := item.get("contexts")
				if ctxs == nil {
					morrer("%s: entrada de %q sem contexts", nome, fn)
				}
				if !querido {
					descartadas++
					continue
				}
				for _, ctx := range ctxs.order {
					if !aplicavel(ctx) {
						continue
					}
					porContexto++
					code := item.str("code")
					if ov := ctxs.m[ctx]; ov != nil {
						if c := ov.str("code"); c != "" {
							code = c
						}
					}
					if code = strings.TrimSpace(code); code == "" {
						continue
					}
					t := Tecnica{Fn: fn, Code: code, Nota: resumir(item.str("comment"))}
					if ctx == "sudo" {
						t.Code = comSudo(code)
					}
					bin.add(ctx, t, peso)
				}
			}
		}
		if bin.vazio() {
			continue
		}
		bin.podar()
		ds.Bins[nome] = bin
	}

	for apelido, alvo := range apelidos {
		origem, ok := ds.Bins[alvo]
		if !ok {
			continue
		}
		ds.Bins[apelido] = renomear(origem, alvo, apelido)
	}

	if totalEntradas < 800 {
		morrer("só %d técnicas lidas (esperado ~820) — o parser perdeu entradas", totalEntradas)
	}
	if porContexto < 400 {
		morrer("só %d pares técnica×contexto — contexts não foi lido direito", porContexto)
	}

	blob, err := json.Marshal(ds)
	if err != nil {
		morrer("serializando: %v", err)
	}
	if err := os.WriteFile(*dst, append(blob, '\n'), 0o644); err != nil {
		morrer("gravando %s: %v", *dst, err)
	}
	fmt.Printf("gtfobins.json: %d binários, %d técnicas lidas (%d descartadas por função irrelevante)\n",
		len(ds.Bins), totalEntradas, descartadas)
	fmt.Printf("gravado em %s (%.0f KB)\n", *dst, float64(len(blob))/1024)
}

func aplicavel(ctx string) bool {
	for _, c := range contextos {
		if c == ctx {
			return true
		}
	}
	return false
}

func (b *Bin) add(ctx string, t Tecnica, peso int) {
	t.peso = peso
	switch ctx {
	case "sudo":
		b.Sudo = append(b.Sudo, t)
	case "suid":
		b.Suid = append(b.Suid, t)
	case "capabilities":
		b.Caps = append(b.Caps, t)
	}
}

func (b *Bin) vazio() bool { return len(b.Sudo)+len(b.Suid)+len(b.Caps) == 0 }

func (b *Bin) podar() {
	b.Sudo = podar(b.Sudo)
	b.Suid = podar(b.Suid)
	b.Caps = podar(b.Caps)
}

func podar(ts []Tecnica) []Tecnica {
	sort.SliceStable(ts, func(i, j int) bool { return ts[i].peso < ts[j].peso })
	if len(ts) > maxPorContexto {
		ts = ts[:maxPorContexto]
	}
	return ts
}

func renomear(b Bin, de, para string) Bin {
	troca := func(ts []Tecnica) []Tecnica {
		out := make([]Tecnica, 0, len(ts))
		for _, t := range ts {
			linhas := strings.Split(t.Code, "\n")
			for i, l := range linhas {
				campos := strings.SplitN(l, " ", 3)
				switch {
				case len(campos) > 0 && campos[0] == de:
					campos[0] = para
				case len(campos) > 1 && campos[0] == "sudo" && campos[1] == de:
					campos[1] = para
				default:
					continue
				}
				linhas[i] = strings.Join(campos, " ")
			}
			t.Code = strings.Join(linhas, "\n")
			out = append(out, t)
		}
		return out
	}
	return Bin{Sudo: troca(b.Sudo), Suid: troca(b.Suid), Caps: troca(b.Caps)}
}

func comSudo(code string) string {
	if strings.Contains(code, "\n") || strings.HasPrefix(code, "sudo ") {
		return code
	}
	return "sudo " + code
}

func resumir(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 160 {
		s = s[:157] + "..."
	}
	return s
}

func coletar(tarPath string) (map[string]string, error) {
	var r io.ReadCloser
	if tarPath != "" {
		f, err := os.Open(tarPath)
		if err != nil {
			return nil, err
		}
		r = f
	} else {
		fmt.Fprintf(os.Stderr, "baixando %s\n", tarURL)
		cl := &http.Client{Timeout: 90 * time.Second}
		resp, err := cl.Get(tarURL)
		if err != nil {
			return nil, fmt.Errorf("baixando o GTFOBins: %w", err)
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			return nil, fmt.Errorf("baixando o GTFOBins: HTTP %d", resp.StatusCode)
		}
		r = resp.Body
	}
	defer r.Close()

	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	defer gz.Close()

	out := map[string]string{}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		dir, nome := filepath.Split(h.Name)
		if filepath.Base(strings.TrimSuffix(dir, "/")) != "_gtfobins" {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, 1<<20))
		if err != nil {
			return nil, err
		}
		out[strings.TrimSuffix(nome, ".md")] = string(b)
	}
	return out, nil
}

func frontMatter(s string) (string, bool) {
	s = strings.TrimLeft(s, "\ufeff \n")
	if !strings.HasPrefix(s, "---") {
		return "", false
	}
	linhas := strings.Split(s[3:], "\n")
	for i, l := range linhas {
		if l := strings.TrimRight(l, "\r"); l == "---" || l == "..." {
			return strings.Join(linhas[:i], "\n"), true
		}
	}
	return "", false
}

type node struct {
	scalar string
	seq    []*node
	m      map[string]*node
	order  []string
}

func (n *node) get(k string) *node {
	if n == nil || n.m == nil {
		return nil
	}
	return n.m[k]
}

func (n *node) str(k string) string {
	if c := n.get(k); c != nil {
		return c.scalar
	}
	return ""
}

func (n *node) set(k string, v *node) {
	if n.m == nil {
		n.m = map[string]*node{}
	}
	if _, existe := n.m[k]; !existe {
		n.order = append(n.order, k)
	}
	n.m[k] = v
}

func parseYAML(s string) *node {
	linhas := strings.Split(s, "\n")
	n, _ := parseBloco(linhas, 0, 0)
	return n
}

func parseBloco(linhas []string, i, ind int) (*node, int) {
	n := &node{}
	for i < len(linhas) {
		linha := linhas[i]
		if vazia(linha) {
			i++
			continue
		}
		col := recuo(linha)
		if col < ind {
			break
		}
		corpo := strings.TrimSpace(linha)

		if len(n.seq) > 0 && !ehItem(corpo) {
			break
		}
		if n.m != nil && ehItem(corpo) {
			break
		}

		if ehItem(corpo) {
			interno := col + 2
			resto := strings.TrimPrefix(corpo, "-")
			resto = strings.TrimPrefix(resto, " ")
			if resto == "" {
				item, prox := parseBloco(linhas, i+1, interno)
				n.seq = append(n.seq, item)
				i = prox
				continue
			}
			linhas[i] = strings.Repeat(" ", interno) + resto
			item, prox := parseBloco(linhas, i, interno)
			n.seq = append(n.seq, item)
			i = prox
			continue
		}

		chave, valor, ok := strings.Cut(corpo, ":")
		if !ok {
			i++
			continue
		}
		chave = strings.TrimSpace(chave)
		valor = strings.TrimSpace(valor)

		switch {
		case ehBlocoEscalar(valor):
			texto, prox := lerBlocoEscalar(linhas, i+1, col+1)
			n.set(chave, &node{scalar: texto})
			i = prox
		case valor != "":
			n.set(chave, &node{scalar: desaspar(valor)})
			i++
		default:
			j := proximaUtil(linhas, i+1)
			switch {
			case j < 0:
				n.set(chave, &node{})
				i = len(linhas)
			case recuo(linhas[j]) > col:
				filho, prox := parseBloco(linhas, j, recuo(linhas[j]))
				n.set(chave, filho)
				i = prox
			case recuo(linhas[j]) == col && ehItem(strings.TrimSpace(linhas[j])):
				filho, prox := parseBloco(linhas, j, col)
				n.set(chave, filho)
				i = prox
			default:
				n.set(chave, &node{})
				i = j
			}
		}
	}
	return n, i
}

func ehBlocoEscalar(v string) bool {
	switch v {
	case "|", "|-", "|+", ">", ">-", ">+":
		return true
	}
	return false
}

func lerBlocoEscalar(linhas []string, i, ind int) (string, int) {
	var corpo []string
	base := -1
	for i < len(linhas) {
		linha := linhas[i]
		if vazia(linha) {
			corpo = append(corpo, "")
			i++
			continue
		}
		col := recuo(linha)
		if col < ind {
			break
		}
		if base < 0 {
			base = col
		}
		if col < base {
			break
		}
		corpo = append(corpo, linha[base:])
		i++
	}
	return strings.TrimRight(strings.Join(corpo, "\n"), "\n"), i
}

func ehItem(corpo string) bool { return corpo == "-" || strings.HasPrefix(corpo, "- ") }

func proximaUtil(linhas []string, i int) int {
	for ; i < len(linhas); i++ {
		if !vazia(linhas[i]) {
			return i
		}
	}
	return -1
}

func vazia(l string) bool { return strings.TrimSpace(l) == "" }

func recuo(l string) int {
	for i, r := range l {
		if r != ' ' {
			return i
		}
	}
	return len(l)
}

func desaspar(s string) string {
	if len(s) >= 2 && (s[0] == '"' && s[len(s)-1] == '"' || s[0] == '\'' && s[len(s)-1] == '\'') {
		return s[1 : len(s)-1]
	}
	return s
}

func morrer(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "gerar: "+f+"\n", a...)
	os.Exit(1)
}
