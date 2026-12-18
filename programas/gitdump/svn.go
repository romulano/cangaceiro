package main

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const tetoSVN = 200

var (
	reChecksumSVN = regexp.MustCompile(`\$sha1\$([0-9a-f]{40})`)
	reMD5SVN      = regexp.MustCompile(`\b[0-9a-f]{32}\b`)
	reTrechoSVN   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_./+ -]*$`)
)

func (d *dump) varrerSVN() {
	raiz := d.c.raiz()
	achou := d.svnModerno(raiz)
	antigo := d.svnAntigo(raiz)
	if !achou && !antigo {
		d.cego(".svn")
	}
}

func (d *dump) svnModerno(raiz string) bool {
	u := raiz + ".svn/wc.db"
	r, err := d.c.get(u)
	if err != nil {
		d.naoTestado(".svn/wc.db: " + err.Error())
		return false
	}
	emitHTTP(r)
	if !r.ok() {
		d.naoTestado(fmt.Sprintf(".svn/wc.db: HTTP %d — o layout do Subversion ≥ 1.7 não foi encontrado", r.status))
		return false
	}
	if !bytes.HasPrefix(r.corpo, []byte("SQLite format 3\x00")) {
		d.naoTestado(fmt.Sprintf(".svn/wc.db respondeu %d com %d bytes que NÃO são um arquivo SQLite (%s) — não é banco de working copy",
			r.status, len(r.corpo), previa(r.corpo, 60)))
		return false
	}
	if d.op.saida != "" {
		p := filepath.Join(d.op.saida, "svn", "wc.db")
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, r.corpo, 0o644)
	}

	shas, trechos := extrairWCDB(r.corpo)
	saida("\n.svn    : wc.db em %s (%d bytes, SQLite) · %d checksums $sha1$\n", u, len(r.corpo), len(shas))

	provados, falhas := d.baixarPristines(raiz, shas)
	det := fmt.Sprintf("%s é servido como arquivo estático: %d bytes de banco SQLite com %d checksums $sha1$. "+
		"%d versões íntegras foram baixadas de .svn/pristine/ e tiveram o SHA-1 recalculado igual ao nome do arquivo",
		u, len(r.corpo), len(shas), provados)
	if falhas > 0 {
		det += fmt.Sprintf("; %d não conferiram ou não responderam", falhas)
	}
	if len(trechos) > 0 {
		det += ". Trechos CRUS de texto do banco (colados como o SQLite os grava; não são caminhos afirmados): " +
			strings.Join(cortarLista(trechos, 20), " | ")
	}
	emit("finding", evt{"ftype": "svn-exposto", "sev": "high",
		"title":  "diretório .svn exposto em " + raiz,
		"detail": det, "url": u, "alvo": raiz + ".svn/",
		"cmds": []string{
			"curl -s " + u + " -o wc.db && sqlite3 wc.db 'select local_relpath, checksum from nodes'",
			toolName + " -u " + raiz + " -svn -rate 20",
		}})

	d.naoTestado(".svn/wc.db: lido por varredura de strings, sem leitor de SQLite — o NOME de cada arquivo " +
		"não foi reconstruído (as colunas de texto saem coladas no mesmo registro); o conteúdo é provado por SHA-1, o caminho não")
	d.cego("svn:nomes")
	for _, t := range cortarLista(trechos, 20) {
		saida("          trecho cru: %s\n", t)
	}
	return true
}

func extrairWCDB(b []byte) (shas []string, trechos []string) {
	vistoS := map[string]bool{}
	for _, m := range reChecksumSVN.FindAllSubmatch(b, -1) {
		s := string(m[1])
		if !vistoS[s] {
			vistoS[s] = true
			shas = append(shas, s)
		}
	}
	sort.Strings(shas)

	vistoT := map[string]bool{}
	for _, corrida := range corridasImprimiveis(b, 4) {
		t := strings.TrimSpace(corrida)
		if len(t) < 4 || len(t) > 400 || !strings.ContainsAny(t, "./") || vistoT[t] {
			continue
		}
		if !reTrechoSVN.MatchString(t) {
			continue
		}
		vistoT[t] = true
		trechos = append(trechos, t)
	}
	sort.Strings(trechos)
	return shas, trechos
}

func corridasImprimiveis(b []byte, minimo int) []string {
	var out []string
	ini := -1
	for i := 0; i <= len(b); i++ {
		imp := i < len(b) && b[i] >= 0x20 && b[i] < 0x7f
		switch {
		case imp && ini < 0:
			ini = i
		case !imp && ini >= 0:
			if i-ini >= minimo {
				out = append(out, string(b[ini:i]))
			}
			ini = -1
		}
	}
	return out
}

func (d *dump) baixarPristines(raiz string, shas []string) (provados, falhas int) {
	n := 0
	for _, s := range shas {
		if n >= tetoSVN {
			d.naoTestado(fmt.Sprintf(".svn/pristine: teto de %d por execução atingido — %d checksums ficaram sem baixar", tetoSVN, len(shas)-n))
			break
		}
		if d.pararAgora() || interrompido.Load() {
			d.naoTestado(".svn/pristine: a varredura parou antes de esgotar os checksums")
			break
		}
		n++
		u := raiz + ".svn/pristine/" + s[:2] + "/" + s + ".svn-base"
		r, err := d.c.get(u)
		if err != nil {
			falhas++
			continue
		}
		if !r.ok() {
			falhas++
			continue
		}
		soma := sha1.Sum(r.corpo)
		if hex.EncodeToString(soma[:]) != s {
			falhas++
			d.naoTestado(fmt.Sprintf(".svn/pristine/%s: respondeu %d e o SHA-1 do corpo NÃO é o do endereço — descartado", curto(s), r.status))
			continue
		}
		provados++
		saida("          pristine %s · %d bytes · SHA-1 do corpo == nome do arquivo\n", curto(s), len(r.corpo))
		d.aproveitarSVN("pristine/"+curto(s), u, r.corpo, s)
	}
	if provados+falhas > 0 {
		saida("          %d de %d versões íntegras provadas pelo SHA-1 (%d recusadas)\n", provados, len(shas), falhas)
	}
	return provados, falhas
}

func (d *dump) svnAntigo(raiz string) bool {
	u := raiz + ".svn/entries"
	r, err := d.c.get(u)
	if err != nil {
		return false
	}
	emitHTTP(r)
	if !r.ok() || pareceHTML(r.corpo) || len(r.corpo) < 4 {
		d.naoTestado(fmt.Sprintf(".svn/entries: HTTP %d — o layout do Subversion ≤ 1.6 não foi encontrado", r.status))
		return false
	}
	ents := parseEntriesSVN(string(r.corpo))
	if len(ents) == 0 {
		d.naoTestado(".svn/entries: respondeu 200 e não parseia como entries de texto — não é working copy antiga")
		return false
	}
	if d.op.saida != "" {
		p := filepath.Join(d.op.saida, "svn", "entries")
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, r.corpo, 0o644)
	}
	saida("\n.svn    : entries (formato texto) em %s · %d arquivos\n", u, len(ents))

	provados, semMD5 := 0, 0
	for i, e := range ents {
		if i >= tetoSVN || d.pararAgora() || interrompido.Load() {
			d.naoTestado(".svn/text-base: a varredura parou antes de esgotar o entries")
			break
		}
		if e.MD5 == "" {
			semMD5++
			continue
		}
		tb := raiz + ".svn/text-base/" + e.Nome + ".svn-base"
		rb, err := d.c.get(tb)
		if err != nil || !rb.ok() {
			continue
		}
		soma := md5.Sum(rb.corpo)
		if hex.EncodeToString(soma[:]) != e.MD5 {
			d.naoTestado(fmt.Sprintf(".svn/text-base/%s: MD5 do corpo ≠ MD5 do entries — descartado", e.Nome))
			continue
		}
		provados++
		d.aproveitarSVN(e.Nome, tb, rb.corpo, "")
		saida("          %-40s %d bytes · MD5 confere com o entries\n", e.Nome, len(rb.corpo))
	}
	if semMD5 > 0 {
		d.naoTestado(fmt.Sprintf(".svn/entries: %d entradas sem MD5 no registro — o conteúdo delas não teria como ser provado e não foi baixado", semMD5))
	}
	if provados == 0 {
		return false
	}
	emit("finding", evt{"ftype": "svn-exposto", "sev": "high",
		"title":  "working copy Subversion (formato antigo) exposta em " + raiz,
		"detail": fmt.Sprintf("%s lista %d arquivos; %d tiveram o conteúdo baixado de .svn/text-base/ com o MD5 conferindo com o do próprio entries", u, len(ents), provados),
		"url":    u, "alvo": raiz + ".svn/",
		"cmds": []string{"curl -s " + u}})
	return true
}

type entradaSVN struct {
	Nome string
	Tipo string
	MD5  string
}

func parseEntriesSVN(s string) []entradaSVN {
	blocos := strings.Split(s, "\x0c")
	var out []entradaSVN
	for i, b := range blocos {
		linhas := strings.Split(strings.Trim(b, "\n"), "\n")
		if len(linhas) < 2 {
			continue
		}
		nome := strings.TrimSpace(linhas[0])
		tipo := strings.TrimSpace(linhas[1])
		if i == 0 {
			if len(linhas) < 3 {
				continue
			}
			nome, tipo = strings.TrimSpace(linhas[1]), strings.TrimSpace(linhas[2])
		}
		if tipo != "file" || nome == "" || strings.ContainsAny(nome, "/\\") {
			continue
		}
		e := entradaSVN{Nome: nome, Tipo: tipo}
		for _, l := range linhas[2:] {
			if m := reMD5SVN.FindString(l); m != "" {
				e.MD5 = m
				break
			}
		}
		out = append(out, e)
	}
	return out
}

func (d *dump) aproveitarSVN(rotulo, u string, dados []byte, sha string) {
	if d.op.saida != "" {
		dst := filepath.Join(d.op.saida, "svn", "conteudo", filepath.FromSlash(strings.TrimPrefix(rotulo, "/")))
		if os.MkdirAll(filepath.Dir(dst), 0o755) == nil && os.WriteFile(dst, dados, 0o644) == nil {
			d.mu.Lock()
			d.materia++
			d.mu.Unlock()
		}
	}
	var ach []achadoSegredo
	switch {
	case cifrado(dados):
		d.mu.Lock()
		d.cifrados = append(d.cifrados, "svn:"+rotulo)
		d.mu.Unlock()
	case ponteiroLFS(dados):
	default:
		ach = varrerSegredos(rotulo, dados)
	}
	if len(ach) > 0 || interessante(rotulo) {
		ev := evt{"key": "svn:" + rotulo, "bytes": len(dados), "preview": previa(dados, 200), "url": u}
		if d.op.saida != "" {
			ev["path"] = filepath.Join(d.op.saida, "svn", "conteudo", filepath.FromSlash(rotulo))
		}
		emit("loot", ev)
		d.loots++
	}
	prova := "MD5 do entries"
	if sha != "" {
		prova = "SHA-1 do nome do pristine"
	}
	for _, a := range ach {
		saida("          SEGREDO em %s: %s/%s = %s (linha %d)\n", rotulo, a.Tipo, a.Servico, mascarar(a.Valor), a.Linha)
		emit("finding", evt{"ftype": "svn-segredo", "sev": "high",
			"title": "segredo em conteúdo versionado do .svn: " + rotulo,
			"detail": fmt.Sprintf("%s (%s) na linha %d de %s; o conteúdo foi provado pelo %s. valor %s (íntegro no -o/-json)",
				a.Tipo, a.Servico, a.Linha, u, prova, mascarar(a.Valor)),
			"url": u, "alvo": "svn:" + rotulo})
		usuario := a.Usuario
		if usuario == "" {
			usuario = a.Chave
		}
		if usuario == "" {
			usuario = a.Tipo
		}
		emit("cred", evt{"user": usuario, "secret": a.Valor, "type": "password",
			"service": a.Servico, "valid": false, "source": "gitdump:svn:" + rotulo})
	}
}

func cortarLista(l []string, n int) []string {
	if len(l) <= n {
		return l
	}
	out := append([]string{}, l[:n]...)
	return append(out, fmt.Sprintf("… e mais %d", len(l)-n))
}
