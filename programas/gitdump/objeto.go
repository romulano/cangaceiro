package main

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

type objeto struct {
	hash  string
	tipo  string
	dados []byte
	fonte string
}

var tiposValidos = map[string]bool{"blob": true, "tree": true, "commit": true, "tag": true}

func inflarObjeto(bruto []byte) (tipo string, dados []byte, err error) {
	zr, err := zlib.NewReader(bytes.NewReader(bruto))
	if err != nil {
		return "", nil, fmt.Errorf("não é um stream zlib: %w", err)
	}
	defer zr.Close()
	plano, err := io.ReadAll(io.LimitReader(zr, maxCorpo))
	if err != nil {
		return "", nil, fmt.Errorf("zlib truncado: %w", err)
	}
	return separarCabecalho(plano)
}

func separarCabecalho(plano []byte) (tipo string, dados []byte, err error) {
	i := bytes.IndexByte(plano, 0)
	if i < 0 || i > 32 {
		return "", nil, fmt.Errorf("sem cabeçalho \"<tipo> <tamanho>\\0\"")
	}
	cab := string(plano[:i])
	esp := strings.IndexByte(cab, ' ')
	if esp <= 0 {
		return "", nil, fmt.Errorf("cabeçalho malformado: %q", cab)
	}
	tipo = cab[:esp]
	if !tiposValidos[tipo] {
		return "", nil, fmt.Errorf("tipo desconhecido: %q", tipo)
	}
	tam, err := strconv.Atoi(cab[esp+1:])
	if err != nil || tam < 0 {
		return "", nil, fmt.Errorf("tamanho inválido no cabeçalho: %q", cab)
	}
	dados = plano[i+1:]
	if len(dados) != tam {
		return "", nil, fmt.Errorf("tamanho declarado %d ≠ payload %d", tam, len(dados))
	}
	return tipo, dados, nil
}

func hashObjeto(tipo string, dados []byte) string {
	h := sha1.New()
	fmt.Fprintf(h, "%s %d", tipo, len(dados))
	h.Write([]byte{0})
	h.Write(dados)
	return hex.EncodeToString(h.Sum(nil))
}

func serializarObjeto(tipo string, dados []byte) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %d", tipo, len(dados))
	b.WriteByte(0)
	b.Write(dados)
	return b.Bytes()
}

func comprimirObjeto(tipo string, dados []byte) []byte {
	var b bytes.Buffer
	zw := zlib.NewWriter(&b)
	zw.Write(serializarObjeto(tipo, dados))
	zw.Close()
	return b.Bytes()
}

func ehHash(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < 40; i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func curto(h string) string {
	if len(h) >= 8 {
		return h[:8]
	}
	return h
}

type commit struct {
	Hash    string
	Tree    string
	Parents []string
	Autor   string
	Email   string
	Data    time.Time
	Comitou string
	CEmail  string
	Msg     string
	Alcance string
	Refs    []string
	NArq    int
}

func parseCommit(hash string, dados []byte) (*commit, error) {
	c := &commit{Hash: hash}
	linhas := bytes.Split(dados, []byte("\n"))
	i := 0
	for ; i < len(linhas); i++ {
		l := string(linhas[i])
		if l == "" {
			i++
			break
		}
		switch {
		case strings.HasPrefix(l, "tree "):
			c.Tree = strings.TrimSpace(l[5:])
		case strings.HasPrefix(l, "parent "):
			p := strings.TrimSpace(l[7:])
			if ehHash(p) {
				c.Parents = append(c.Parents, p)
			}
		case strings.HasPrefix(l, "author "):
			c.Autor, c.Email, c.Data = parseAssinatura(l[7:])
		case strings.HasPrefix(l, "committer "):
			c.Comitou, c.CEmail, _ = parseAssinatura(l[10:])
		}
	}
	if !ehHash(c.Tree) {
		return nil, fmt.Errorf("commit %s sem árvore válida", curto(hash))
	}
	if i < len(linhas) {
		msg := string(bytes.Join(linhas[i:], []byte("\n")))
		msg = strings.TrimSpace(msg)
		if n := strings.IndexByte(msg, '\n'); n >= 0 {
			msg = msg[:n]
		}
		c.Msg = msg
	}
	return c, nil
}

func parseAssinatura(s string) (nome, email string, t time.Time) {
	s = strings.TrimSpace(s)
	a := strings.LastIndex(s, "<")
	b := strings.LastIndex(s, ">")
	if a >= 0 && b > a {
		nome = strings.TrimSpace(s[:a])
		email = s[a+1 : b]
		s = strings.TrimSpace(s[b+1:])
	} else {
		nome = s
		s = ""
	}
	campos := strings.Fields(s)
	if len(campos) >= 1 {
		if sec, err := strconv.ParseInt(campos[0], 10, 64); err == nil {
			zona := 0
			if len(campos) >= 2 && len(campos[1]) == 5 {
				hh, e1 := strconv.Atoi(campos[1][1:3])
				mm, e2 := strconv.Atoi(campos[1][3:5])
				if e1 == nil && e2 == nil {
					zona = hh*3600 + mm*60
					if campos[1][0] == '-' {
						zona = -zona
					}
				}
			}
			t = time.Unix(sec, 0).In(time.FixedZone("", zona))
		}
	}
	return nome, email, t
}

type entradaTree struct {
	Modo string
	Nome string
	Hash string
}

func (e entradaTree) ehDir() bool     { return e.Modo == "40000" || e.Modo == "040000" }
func (e entradaTree) ehSubmod() bool  { return e.Modo == "160000" }
func (e entradaTree) ehSimlink() bool { return e.Modo == "120000" }

func parseTree(dados []byte) ([]entradaTree, error) {
	var out []entradaTree
	for i := 0; i < len(dados); {
		esp := bytes.IndexByte(dados[i:], ' ')
		if esp < 0 {
			return nil, fmt.Errorf("árvore malformada: sem espaço após o modo")
		}
		modo := string(dados[i : i+esp])
		i += esp + 1
		nul := bytes.IndexByte(dados[i:], 0)
		if nul < 0 {
			return nil, fmt.Errorf("árvore malformada: nome sem NUL")
		}
		nome := string(dados[i : i+nul])
		i += nul + 1
		if i+20 > len(dados) {
			return nil, fmt.Errorf("árvore malformada: SHA-1 truncado")
		}
		out = append(out, entradaTree{Modo: modo, Nome: nome,
			Hash: hex.EncodeToString(dados[i : i+20])})
		i += 20
	}
	return out, nil
}

func parseTag(dados []byte) (alvo, tipo string) {
	for _, l := range strings.Split(string(dados), "\n") {
		if l == "" {
			break
		}
		if strings.HasPrefix(l, "object ") {
			alvo = strings.TrimSpace(l[7:])
		}
		if strings.HasPrefix(l, "type ") {
			tipo = strings.TrimSpace(l[5:])
		}
	}
	return alvo, tipo
}
