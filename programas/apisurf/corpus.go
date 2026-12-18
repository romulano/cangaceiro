package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type itemCorpus struct {
	Arquivo string            `json:"arquivo"`
	Metodo  string            `json:"metodo"`
	URL     string            `json:"url"`
	Origem  string            `json:"origem"`
	Corpo   string            `json:"corpo,omitempty"`
	CType   string            `json:"ctype,omitempty"`
	Acao    string            `json:"acao,omitempty"`
	AcaoID  string            `json:"acao_id,omitempty"`
	Idents  map[string]string `json:"identificadores,omitempty"`
	Testado bool              `json:"testado"`
	Porque  string            `json:"porque,omitempty"`
}

type corpus struct {
	dir   string
	itens []itemCorpus
	n     int
}

func novoCorpus(dir string) (*corpus, error) {
	if dir == "" {
		return &corpus{}, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	return &corpus{dir: dir}, nil
}

var reNomeArq = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func (c *corpus) gravar(rotulo, metodo, alvo string, hdrs []hdrKV, corpoReq string, meta itemCorpus) string {
	if c.dir == "" {
		return ""
	}
	c.n++
	u, err := url.Parse(alvo)
	if err != nil {
		return ""
	}
	caminho := u.RequestURI()
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s %s HTTP/1.1\r\n", metodo, caminho)
	fmt.Fprintf(&sb, "Host: %s\r\n", u.Host)
	fmt.Fprintf(&sb, "User-Agent: %s\r\n", uaPadrao)
	for _, h := range hdrs {
		fmt.Fprintf(&sb, "%s: %s\r\n", h.K, h.V)
	}
	sb.WriteString("\r\n")
	sb.WriteString(corpoReq)

	nome := fmt.Sprintf("%03d-%s.txt", c.n, reNomeArq.ReplaceAllString(rotulo, "_"))
	if len(nome) > 90 {
		nome = nome[:86] + ".txt"
	}
	p := filepath.Join(c.dir, nome)
	if err := os.WriteFile(p, []byte(sb.String()), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, toolName+": não consegui gravar "+p+": "+err.Error())
		return ""
	}
	meta.Arquivo = p
	meta.Metodo = metodo
	meta.URL = alvo
	meta.Corpo = corpoReq
	c.itens = append(c.itens, meta)
	emit("loot", evt{"path": p, "bytes": sb.Len(), "url": alvo})
	return p
}

func (c *corpus) gravarResposta(arqReq string, r resposta) string {
	if c.dir == "" || arqReq == "" {
		return ""
	}
	p := strings.TrimSuffix(arqReq, ".txt") + ".resposta.txt"
	var sb strings.Builder
	if r.Err != nil {
		fmt.Fprintf(&sb, "erro de rede: %s\n", r.Err)
	} else {
		fmt.Fprintf(&sb, "HTTP %d  %d bytes  ctype=%s  sim=%s  %dms\n\n", r.Status, r.Len, r.CType, r.Sim, r.MS)
		sb.WriteString(r.Corpo)
	}
	if err := os.WriteFile(p, []byte(sb.String()), 0o644); err != nil {
		return ""
	}
	return p
}

func (c *corpus) fechar() (string, error) {
	if c.dir == "" {
		return "", nil
	}
	p := filepath.Join(c.dir, "corpus.json")
	b, err := json.MarshalIndent(c.itens, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		return "", err
	}
	emit("loot", evt{"path": p, "bytes": len(b)})
	return p, nil
}

func aspas(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func cmdCurlAcao(base, rota, id, args string, ident []hdrKV) string {
	var sb strings.Builder
	sb.WriteString("curl -s -i -X POST " + aspas(juntarURL(base, rota)))
	sb.WriteString(" -H " + aspas("Next-Action: "+id))
	sb.WriteString(" -H " + aspas("Content-Type: "+ctypeAcao))
	for _, h := range ident {
		sb.WriteString(" -H " + aspas(h.K+": "+h.V))
	}
	sb.WriteString(" --data " + aspas(naoVazio(args, "[]")))
	return sb.String()
}

func cmdRacer(arq string) string {
	return "racer -f " + arq + " -n 5 -baseline"
}

func cmdAuthzprobe(u string, ident []hdrKV) string {
	s := "authzprobe -u " + aspas(u)
	for _, h := range ident {
		s += " -como " + aspas(h.K+": "+h.V)
	}
	return s
}
