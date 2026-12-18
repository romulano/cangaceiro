package main

import (
	"fmt"
	"sort"
	"strings"
)

var filaPorClasse = map[string][]string{
	"literal":             {"dec", "oct", "hex", "curto", "v6map", "v6alt", "dns", "pontofinal", "unicode", "encode", "esquema", "porta", "crlf", "userinfo", "sufixo", "redirect", "rebind"},
	"resolve-dns":         {"redirect", "rebind", "userinfo", "sufixo", "encode", "crlf", "esquema", "pontofinal", "porta", "dns", "unicode", "dec", "oct", "hex", "curto", "v6map", "v6alt"},
	"resolve-dns-estrito": {"redirect", "rebind", "userinfo", "encode", "sufixo", "crlf", "esquema", "porta", "unicode", "dec", "oct", "hex", "curto", "v6map", "v6alt", "dns", "pontofinal"},
	"allowlist":           {"sufixo", "userinfo", "encode", "pontofinal", "crlf", "esquema", "redirect", "porta", "unicode", "dns", "dec", "oct", "hex", "curto", "v6map", "v6alt", "rebind"},
}

func classificar(invAceito, pubAceito, nipAceito bool) string {
	switch {
	case !pubAceito:
		return "allowlist"
	case nipAceito:
		return "literal"
	case invAceito:
		return "resolve-dns"
	default:
		return "resolve-dns-estrito"
	}
}

func filaDaClasse(classe string, disponiveis []string) []string {
	ordem, ok := filaPorClasse[classe]
	if !ok {
		ordem = famOrdem
	}
	pos := map[string]int{}
	for i, f := range ordem {
		pos[f] = i
	}
	out := append([]string(nil), disponiveis...)
	sort.SliceStable(out, func(i, j int) bool {
		pi, oki := pos[out[i]]
		pj, okj := pos[out[j]]
		if !oki {
			pi = len(ordem) + 1
		}
		if !okj {
			pj = len(ordem) + 1
		}
		return pi < pj
	})
	return out
}

func linhaEvidencia(r Resultado) string {
	verbo := "RECUSADO"
	if r.Aceito {
		verbo = "aceito"
	}
	s := fmt.Sprintf("%s → %d %s", r.Cand.URL, r.Status, verbo)
	if r.Erro != "" {
		s += " (erro de transporte: " + r.Erro + ")"
	} else if r.Motivo != "" {
		s += " " + r.Motivo
	}
	return s
}

type corrida struct {
	o          *opcoes
	ger        *gerador
	ponto      string
	C0ok       bool
	C0ms       int
	C1, C1rep  Resultado
	C2         Resultado
	C2forma    string
	C2sufixo   bool
	C2hit      *Hit
	C3inv      Resultado
	C3nip      Resultado
	Classe     string
	Evidencia  []string
	FamUteis   []string
	FamPuladas []string

	Res       []Resultado
	Hits      map[string][]Hit
	jaEmitido map[string]bool
	Achados   int
	Bypass    int
	Limpos    int
	SemFiltro bool
}

var ftypeControle = map[string]bool{
	"ssrf-egress-confirmado":      true,
	"ssrf-entrega-nao-comprovada": true,
	"ssrf-candidate":              true,
}

func (c *corrida) hitsDe(nonce string) []Hit { return c.Hits[nonce] }

func (c *corrida) resultadoDe(fam, papel string) *Resultado {
	for i := range c.Res {
		if c.Res[i].Cand.Fam == fam && c.Res[i].Cand.Papel == papel && c.Res[i].Aceito {
			return &c.Res[i]
		}
	}
	return nil
}

var aoAchar func(ftype, sev, titulo string)

func (c *corrida) achado(ftype, sev, titulo, detalhe, url, alvo string, cmds []string) {
	c.Achados++
	if aoAchar != nil {
		aoAchar(ftype, sev, titulo)
	}
	if !ftypeControle[ftype] {
		c.Bypass++
	}
	f := evt{"ftype": ftype, "sev": sev, "title": titulo}
	if detalhe != "" {
		f["detail"] = detalhe
	}
	if url != "" {
		f["url"] = url
	}
	if alvo != "" {
		f["alvo"] = alvo
	}
	if len(cmds) > 0 {
		f["cmds"] = cmds
	}
	emit("finding", f)
	if !jsonOut {
		fmt.Printf("\n[%s] %s\n  %s\n", strings.ToUpper(sev), titulo, strings.ReplaceAll(detalhe, "\n", "\n  "))
		for _, cm := range cmds {
			fmt.Printf("  $ %s\n", cm)
		}
	}
}

func (c *corrida) candidatoParaMotor(base *Req, vencedor Resultado) (string, bool) {
	if !strings.EqualFold(base.Method, "GET") || !strings.HasPrefix(strings.ToLower(c.ponto), "query:") {
		return "", false
	}
	d, err := parseDestino(vencedor.Cand.URL)
	if err != nil || d.Host == "" {
		return "", false
	}
	caminho := c.ger.dest.Path
	if i := strings.IndexAny(caminho, "?#"); i >= 0 {
		caminho = caminho[:i]
	}
	if caminho == "" {
		caminho = "/"
	}
	interno := d.Scheme + "://" + d.Host + ":PORT" + caminho
	r, err := injetar(base, c.ponto, interno)
	if err != nil {
		return "", false
	}
	u := r.urlCompleta()
	if !strings.Contains(u, "PORT") {
		return "", false
	}
	return u, true
}

func linhaSSRFScan(base *Req, ponto, interno string) string {
	r, err := injetar(base, ponto, interno)
	if err != nil {
		return ""
	}
	cmd := "ssrfscan -u '" + r.urlCompleta() + "'"
	if !strings.EqualFold(base.Method, "GET") {
		cmd += " -X " + strings.ToUpper(base.Method)
		if len(r.Body) > 0 {
			cmd += " -d '" + string(r.Body) + "'"
		}
	}
	for _, h := range base.Headers {
		if strings.EqualFold(h.K, "authorization") || strings.EqualFold(h.K, "cookie") ||
			strings.EqualFold(h.K, "content-type") {
			cmd += " -H '" + h.K + ": " + h.V + "'"
		}
	}
	return cmd + " -json"
}
