package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"aclbypass/rawreq"
)

type medida struct {
	status   int
	tam      int
	sha      string
	sim      uint64
	titulo   string
	ctype    string
	redirect string
	corpo    []byte
	semCorpo bool
	clen     int
	ms       int
	linha    string
	req      []byte
	res      []byte
}

func (m medida) String() string {
	if m.semCorpo {
		if m.clen >= 0 {
			return fmt.Sprintf("%d (sem corpo, Content-Length %d)", m.status, m.clen)
		}
		return fmt.Sprintf("%d (sem corpo)", m.status)
	}
	return fmt.Sprintf("%d (%d bytes)", m.status, m.tam)
}

func medir(r *rawreq.Resposta, linha string) medida {
	m := medida{
		status: r.Status, tam: r.Bytes, sim: SimHash(r.Corpo), corpo: r.Corpo,
		semCorpo: r.SemCorpo, clen: r.ContentLength(), ms: r.Ms, linha: linha,
		redirect: r.Get("Location"), ctype: r.Get("Content-Type"),
		req: r.ReqCru, res: r.ResCru,
	}
	s := sha256.Sum256(r.Corpo)
	m.sha = hex.EncodeToString(s[:])
	m.titulo = extrairTitulo(r.Corpo)
	return m
}

func extrairTitulo(b []byte) string {
	s := string(b)
	i := strings.Index(strings.ToLower(s), "<title")
	if i < 0 {
		return ""
	}
	j := strings.IndexByte(s[i:], '>')
	if j < 0 {
		return ""
	}
	s = s[i+j+1:]
	k := strings.Index(strings.ToLower(s), "</title>")
	if k < 0 {
		if len(s) > 200 {
			s = s[:200]
		}
	} else {
		s = s[:k]
	}
	return strings.Join(strings.Fields(s), " ")
}

func (m medida) mesmoCorpo(o medida) bool {
	if m.semCorpo != o.semCorpo {
		return false
	}
	if m.semCorpo {
		return m.status == o.status && m.clen == o.clen
	}
	if m.sha == o.sha {
		return true
	}
	if m.tam == 0 || o.tam == 0 {
		return m.tam == o.tam
	}
	d := m.tam - o.tam
	if d < 0 {
		d = -d
	}
	margem := o.tam / 20
	if margem < 32 {
		margem = 32
	}
	return d <= margem && Hamming(m.sim, o.sim) <= 3
}

func tokenizar(b []byte) map[string]bool {
	out := map[string]bool{}
	var cur strings.Builder
	solta := func() {
		if cur.Len() >= 8 {
			out[cur.String()] = true
		}
		cur.Reset()
	}
	for _, c := range b {
		switch c {
		case '<', '>', '"', '\'', '{', '}', '=', ' ', '\t', '\r', '\n', ',', ';', '(', ')', '[', ']':
			solta()
		default:
			if c < 32 || c > 126 {
				solta()
				continue
			}
			cur.WriteByte(c)
		}
	}
	solta()
	return out
}

func discriminante(auth1, auth2 []byte, negativos ...[]byte) (string, bool) {
	a1 := tokenizar(auth1)
	a2 := tokenizar(auth2)
	ruim := map[string]bool{}
	for _, n := range negativos {
		for t := range tokenizar(n) {
			ruim[t] = true
		}
	}
	var cand []string
	for t := range a1 {
		if a2[t] && !ruim[t] {
			cand = append(cand, t)
		}
	}
	if len(cand) == 0 {
		return "", false
	}
	sort.Slice(cand, func(i, j int) bool {
		if len(cand[i]) != len(cand[j]) {
			return len(cand[i]) > len(cand[j])
		}
		return cand[i] < cand[j]
	})
	return cand[0], true
}

func irmaoNonce(caminho, query, nonce string) (string, string) {
	barra := strings.HasSuffix(caminho, "/") && caminho != "/"
	c := strings.TrimSuffix(caminho, "/")
	i := strings.LastIndexByte(c, '/')
	pai, folha := "", c
	if i >= 0 {
		pai, folha = c[:i], c[i+1:]
	}
	if j := strings.IndexByte(folha, ';'); j >= 0 {
		folha = folha[:j]
	}
	if folha == "" {
		folha = "aclbypass"
	}
	novo := pai + "/" + folha + "-" + nonce
	if barra {
		novo += "/"
	}
	return novo, query
}

func acimaDaRaiz(alvoCru string) bool {
	c := alvoCru
	if i := strings.IndexAny(c, "?#"); i >= 0 {
		c = c[:i]
	}
	if i := strings.Index(c, "://"); i >= 0 {
		if j := strings.IndexByte(c[i+3:], '/'); j >= 0 {
			c = c[i+3+j:]
		} else {
			c = "/"
		}
	}
	r := strings.NewReplacer("%2e", ".", "%2E", ".", "%2f", "/", "%2F", "/")
	c = r.Replace(c)
	prof := 0
	for _, seg := range strings.Split(c, "/") {
		seg = strings.TrimSuffix(seg, ";")
		if i := strings.IndexByte(seg, ';'); i >= 0 {
			seg = seg[:i]
		}
		switch seg {
		case "", ".":
		case "..":
			prof--
			if prof < 0 {
				return true
			}
		default:
			prof++
		}
	}
	return false
}

const (
	vBloqueada   = "bloqueada"
	vMovimento   = "movimento"
	vProva       = "prova"
	vDescartada  = "descartada-controle"
	vNormalizada = "normalizada-na-borda"
	vPerdida     = "perdida-no-fio"
	vErro        = "erro"
)

type controles struct {
	base     medida
	auth     medida
	temAuth  bool
	raiz     medida
	temRaiz  bool
	nonce    medida
	temNonce bool
	disc     string
	temDisc  bool
	discDe   string
}

func (c controles) negativos() [][]byte {
	out := [][]byte{c.base.corpo}
	if c.temNonce {
		out = append(out, c.nonce.corpo)
	}
	if c.temRaiz {
		out = append(out, c.raiz.corpo)
	}
	return out
}

func (c controles) casaNegativo(m medida) bool {
	if !m.semCorpo && m.tam == 0 {
		return true
	}
	if m.mesmoCorpo(c.base) {
		return true
	}
	if c.temNonce && m.mesmoCorpo(c.nonce) {
		return true
	}
	if c.temRaiz && m.mesmoCorpo(c.raiz) {
		return true
	}
	return false
}

func normalizadaNaBorda(m medida, caminho string) bool {
	if m.status < 300 || m.status >= 400 || m.redirect == "" {
		return false
	}
	loc := m.redirect
	if i := strings.Index(loc, "://"); i >= 0 {
		if j := strings.IndexByte(loc[i+3:], '/'); j >= 0 {
			loc = loc[i+3+j:]
		}
	}
	if i := strings.IndexAny(loc, "?#"); i >= 0 {
		loc = loc[:i]
	}
	return loc == caminho || loc == strings.TrimSuffix(caminho, "/") || loc == caminho+"/"
}
