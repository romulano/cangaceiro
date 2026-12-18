package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

type par struct{ k, v string }

type tentativa struct {
	Rotulo      string
	Familia     string
	Nota        string
	RedirectURI string
	URL         string
	Nonce       string
	State       string
	Hops        []hop
	EstagioMax  string
	ErrCode     string
	Status      int
	Location    string
	Dest        destino
	Segredo     string
	SegredoVal  string
	Onde        string
	StateEcoado bool
	Externo     bool
	Ambiguo     bool
	Divergiu    bool
	Veredito    string

	Verifier    string
	Trocado     bool
	TokenStatus int
	TokenErr    string
	AccessToken string
	IDToken     string
	Sub         string
}

const (
	vAceito    = "aceito"
	vInterno   = "aceito-interno"
	vLegitimo  = "aceito-legitimo"
	vIgnorado  = "ignorado"
	vRejeitado = "rejeitado"
	vNaoChegou = "nao-chegou"
	vAmbiguo   = "ambiguo"
)

type app struct {
	o        *opcoes
	cli      *http.Client
	cli2     *http.Client
	lim      *limitador
	md       *metadados
	authBase string
	rawQuery string
	legit    string
	clientID string
	respType string
	tokenURL string
	userURL  string
	proprios map[string]bool
	evil     string
	conta    string
	achados  int
	hist     map[string]int
	total    int
	maxGeral string
	seq      int

	familias    map[string]bool
	aceitas     []tentativa
	c1          tentativa
	c2          tentativa
	invalidadas int
	pararMotivo string
	fatal       string
	registro    []achado
	naoRodaram  []string
}

func nonceHex() string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "00000000"
	}
	return hex.EncodeToString(b)
}

func (a *app) montarAuthorize(ruri, state string, extras []par, remover []string) string {
	q := a.rawQuery
	if ruri != "" {
		q = trocarParam(q, "redirect_uri", ruri)
	}
	if state != "" {
		q = trocarParam(q, "state", state)
	}
	for _, e := range extras {
		q = trocarParam(q, e.k, e.v)
	}
	for _, k := range remover {
		q = removerParam(q, k)
	}
	return a.authBase + "?" + q
}

func (a *app) tentar(ctx context.Context, cli *http.Client, rotulo, familia, nota, ruri string,
	extras []par, remover []string) tentativa {
	t := tentativa{Rotulo: rotulo, Familia: familia, Nota: nota, RedirectURI: ruri}
	t.Nonce = nonceHex()
	t.State = "oap" + t.Nonce
	semState := false
	for _, k := range remover {
		if k == "state" {
			semState = true
		}
	}
	st := t.State
	if semState {
		st = ""
	}
	t.URL = a.montarAuthorize(ruri, st, extras, remover)
	t.Hops = seguirCadeia(ctx, cli, a.lim, a.o, pedido{metodo: "GET", url: t.URL}, a.proprios)
	a.avaliar(&t)
	a.total++
	a.hist[t.EstagioMax]++
	if ordemEstagio[t.EstagioMax] > ordemEstagio[a.maxGeral] {
		a.maxGeral = t.EstagioMax
	}
	if a.o.saida != "" {
		a.gravarCadeia(t)
	}
	return t
}

func (a *app) avaliar(t *tentativa) {
	t.EstagioMax = estagioMaximo(t.Hops)
	t.Status = ultimoStatus(t.Hops)
	for _, h := range t.Hops {
		if h.Estagio == estValida || h.Estagio == estLogin {
			if _, ec := classificarEstagio(h.Status, h.Location, h.Ctype, h.Corpo); ec != "" && t.ErrCode == "" {
				t.ErrCode = ec
			}
		}
	}
	he := hopDaEmissao(t.Hops)
	if he == nil {
		switch t.EstagioMax {
		case estValida:
			t.Veredito = vRejeitado
		case estLogin, estConsent:
			t.Veredito = vNaoChegou
		default:
			t.Veredito = vAmbiguo
		}
		if len(t.Hops) > 0 {
			u := t.Hops[len(t.Hops)-1]
			t.Location, t.Dest = u.Location, u.Dest
		}
		t.Segredo = "nenhum"
		return
	}
	t.Location = he.Location
	t.Dest = he.Dest
	t.Divergiu = he.Dest.Divergiu
	t.Segredo, t.SegredoVal, t.Onde = segredoDe(he.Location)
	t.StateEcoado = t.State != "" && strings.Contains(stateDe(he.Location), t.Nonce)

	extGo := t.Dest.Go != "" && !a.proprios[t.Dest.Go]
	extW := t.Dest.Whatwg != "" && !a.proprios[t.Dest.Whatwg]
	t.Externo = extGo && extW
	t.Ambiguo = extGo != extW

	switch {
	case t.Externo:
		t.Veredito = vAceito
	case t.Ambiguo:
		t.Veredito = vAceito
	case t.RedirectURI == a.legit:
		t.Veredito = vLegitimo
	case ehOURIRegistrado(he.Location, a.legit):
		t.Veredito = vIgnorado
	default:
		t.Veredito = vInterno
	}
}

func ehOURIRegistrado(loc, legit string) bool {
	if legit == "" || !strings.HasPrefix(loc, legit) {
		return false
	}
	if len(loc) == len(legit) {
		return true
	}
	switch loc[len(legit)] {
	case '?', '#', '&':
		return true
	}
	return false
}

func (a *app) gravarCadeia(t tentativa) {
	if err := os.MkdirAll(a.o.saida, 0o755); err != nil {
		return
	}
	a.seq++
	nome := fmt.Sprintf("%03d-%s.txt", a.seq, strings.NewReplacer("/", "_", " ", "_").Replace(t.Rotulo))
	var b strings.Builder
	fmt.Fprintf(&b, "tentativa   : %s\nfamília     : %s\nredirect_uri: %s\nnonce/state : %s / %s\nauthorize   : %s\n\n",
		t.Rotulo, t.Familia, t.RedirectURI, t.Nonce, t.State, t.URL)
	for _, h := range t.Hops {
		fmt.Fprintf(&b, "hop %d  %s %s\n  status  : %d (%s, %d bytes, %d ms)\n",
			h.N, h.Metodo, h.URL, h.Status, h.Estagio, h.Len, h.Ms)
		if h.Location != "" {
			fmt.Fprintf(&b, "  Location: %s\n  destino : net/url=%s  navegador=%s  divergiu=%v\n",
				h.Location, h.Dest.Go, h.Dest.Whatwg, h.Dest.Divergiu)
		}
		if h.Erro != "" {
			fmt.Fprintf(&b, "  erro    : %s\n", h.Erro)
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "veredito    : %s (estágio máximo %s, segredo %s)\n", t.Veredito, t.EstagioMax, t.Segredo)
	os.WriteFile(filepath.Join(a.o.saida, nome), []byte(b.String()), 0o644)
}

func (a *app) emitirTentativa(t tentativa) {
	e := evt{
		"variante": t.Rotulo, "familia": t.Familia, "redirect_uri": t.RedirectURI,
		"nonce": t.Nonce, "veredito": t.Veredito, "estagio_max": t.EstagioMax,
		"status": t.Status, "segredo": t.Segredo,
	}
	if t.ErrCode != "" {
		e["err_code"] = t.ErrCode
	}
	if t.Location != "" {
		e["location"] = t.Location
	}
	if t.Dest.Go != "" || t.Dest.Whatwg != "" {
		e["dest_host"] = t.Dest.Go
		e["dest_host_whatwg"] = t.Dest.Whatwg
	}
	if t.Divergiu {
		e["parser_divergiu"] = true
	}
	if t.Segredo != "nenhum" && t.Segredo != "" {
		e["state_ecoado"] = t.StateEcoado
	}
	if t.TokenStatus != 0 {
		e["trocado"] = t.Trocado
		e["token_status"] = t.TokenStatus
		if t.TokenErr != "" {
			e["token_err"] = t.TokenErr
		}
	}
	if t.Sub != "" {
		e["sub"] = t.Sub
	}
	emit("oauthtry", e)
}
