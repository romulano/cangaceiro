package main

import (
	_ "embed"
	"encoding/json"
	"sort"
	"strings"
)

//go:embed kev.json
var kevRaw []byte

type Entrada struct {
	CVE     string   `json:"cve"`
	Vendor  string   `json:"vendor"`
	Product string   `json:"product"`
	Nome    string   `json:"nome"`
	Resumo  string   `json:"resumo"`
	Ransom  bool     `json:"ransom"`
	CWEs    []string `json:"cwes,omitempty"`
	Desde   string   `json:"desde"`
}

type KEV struct {
	Fonte    string    `json:"fonte"`
	Versao   string    `json:"versao_catalogo"`
	GeradoEm string    `json:"gerado_em"`
	Entradas []Entrada `json:"entradas"`
}

func carregarKEV() (*KEV, error) {
	var k KEV
	if err := json.Unmarshal(kevRaw, &k); err != nil {
		return nil, err
	}
	return &k, nil
}

var stopwords = map[string]bool{
	"server": true, "http": true, "web": true, "for": true, "and": true,
	"the": true, "manager": true, "service": true, "software": true,
	"system": true, "client": true, "application": true, "framework": true,
	"os": true, "data": true, "core": true, "network": true, "cloud": true,
}

type Match struct {
	Entrada
	Forte bool
}

func (k *KEV) Casar(banner string) []Match {
	b := " " + normalizar(banner) + " "
	if strings.TrimSpace(b) == "" {
		return nil
	}
	var fortes, fracos []Match
	visto := map[string]bool{}
	temForte := false
	for _, e := range k.Entradas {
		if visto[e.CVE] {
			continue
		}
		switch {
		case casaProduto(b, e.Product):
			visto[e.CVE] = true
			temForte = true
			fortes = append(fortes, Match{Entrada: e, Forte: true})
		case casaTermo(b, e.Vendor):
			visto[e.CVE] = true
			fracos = append(fracos, Match{Entrada: e, Forte: false})
		}
	}
	out := fortes
	if !temForte {
		out = fracos
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Desde > out[j].Desde })
	return out
}

func casaProduto(bannerNorm, produto string) bool {
	for _, tok := range strings.Fields(normalizar(produto)) {
		if len(tok) < 4 || stopwords[tok] {
			continue
		}
		return temToken(bannerNorm, tok)
	}
	return false
}

func temToken(bannerNorm, tok string) bool {
	return strings.Contains(bannerNorm, " "+tok+" ") ||
		strings.Contains(bannerNorm, " "+tok) && strings.HasSuffix(bannerNorm, tok)
}

func casaTermo(bannerNorm, termo string) bool {
	for _, tok := range strings.Fields(normalizar(termo)) {
		if len(tok) < 4 || stopwords[tok] {
			continue
		}
		if strings.Contains(bannerNorm, " "+tok+" ") ||
			strings.Contains(bannerNorm, " "+tok) && strings.HasSuffix(bannerNorm, tok) {
			return true
		}
	}
	return false
}

func normalizar(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte(' ')
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}
