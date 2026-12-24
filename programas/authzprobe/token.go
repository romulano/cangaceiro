package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

// marcadorToken é trocado, a cada requisição, por um token recém-emitido.
const marcadorToken = "{TOKEN}"

const maxGuardados = 20

// recusou diz se a resposta é uma recusa de acesso. 429 e 5xx ficam de fora: são
// ausência de teste, não resposta do controle de acesso.
func recusou(r resposta) bool {
	return r.status >= 300 && r.status < 500 && r.status != http.StatusTooManyRequests
}

func aceitou(r resposta) bool { return r.status >= 200 && r.status < 300 }

func comToken(o opcoes, token string) opcoes {
	o.url = strings.ReplaceAll(o.url, marcadorToken, url.QueryEscape(token))
	o.corpo = strings.ReplaceAll(o.corpo, marcadorToken, token)
	comum := make(listaFlag, len(o.comum))
	for i, h := range o.comum {
		comum[i] = strings.ReplaceAll(h, marcadorToken, token)
	}
	o.comum = comum
	return o
}

func usaToken(o opcoes) bool {
	return strings.Contains(o.url+o.corpo+strings.Join(o.comum, "\n"), marcadorToken)
}

// emitir pede um token com a identidade dada. A recusa do alvo volta como resposta com
// token vazio; erro é só o que impede de concluir (rede, resposta sem token legível).
func emitir(ctx context.Context, c *http.Client, o opcoes, ident []string, lim *limitador) (string, resposta, error) {
	e := opcoes{metodo: o.emitirMetodo, maxCorpo: o.maxCorpo}
	for _, h := range o.comum {
		if !strings.Contains(h, marcadorToken) {
			e.comum = append(e.comum, h)
		}
	}
	r, ok := pedir(ctx, c, e, o.emitir, o.emitirCorpo, ident, lim)
	if !ok {
		return "", r, fmt.Errorf("a emissão (%s) não respondeu", o.emitir)
	}
	if !aceitou(r) {
		return "", r, nil
	}
	t, err := extrairToken(r.corpo, o.campo)
	return t, r, err
}

// extrairToken lê o token do JSON. Sem -campo, só aceita quando há UM texto possível:
// adivinhar entre vários faria o teste inteiro rodar com o valor errado.
func extrairToken(corpo []byte, campo string) (string, error) {
	var v any
	if json.Unmarshal(corpo, &v) != nil {
		s := strings.TrimSpace(string(corpo))
		if campo == "" && s != "" && len(s) <= 4096 && !strings.ContainsAny(s, " \t\r\n<") {
			return s, nil
		}
		return "", fmt.Errorf("a emissão não devolveu JSON nem um token puro")
	}
	folhas := map[string]string{}
	var andar func(p string, v any)
	andar = func(p string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, f := range x {
				andar(strings.TrimPrefix(p+"."+k, "."), f)
			}
		case []any:
			for i, f := range x {
				andar(strings.TrimPrefix(fmt.Sprintf("%s.%d", p, i), "."), f)
			}
		case string:
			if x != "" {
				folhas[p] = x
			}
		}
	}
	andar("", v)
	if campo != "" {
		if t := folhas[campo]; t != "" {
			return t, nil
		}
	} else if len(folhas) == 1 {
		for _, t := range folhas {
			return t, nil
		}
	}
	nomes := make([]string, 0, len(folhas))
	for k := range folhas {
		nomes = append(nomes, k)
	}
	sort.Strings(nomes)
	return "", fmt.Errorf("não sei qual campo é o token: use -campo com um destes: %s", strings.Join(nomes, ", "))
}

// tokenInvalido tem a mesma forma do token real (tamanho, hífens, classe de cada
// caractere) e outro valor. É o controle negativo: como o alvo diz "não" a um token.
func tokenInvalido(modelo string) string {
	b := make([]byte, len(modelo))
	rand.Read(b)
	hexa := strings.Trim(strings.ToLower(modelo), "0123456789abcdef-") == ""
	letra := func(n byte, base byte) byte {
		if hexa {
			return base + n%6
		}
		return base + n%26
	}
	out := []byte(modelo)
	for i, m := range out {
		switch {
		case m >= '0' && m <= '9':
			out[i] = '0' + b[i]%10
		case m >= 'a' && m <= 'z':
			out[i] = letra(b[i], 'a')
		case m >= 'A' && m <= 'Z':
			out[i] = letra(b[i], 'A')
		}
	}
	if string(out) == modelo {
		return hex.EncodeToString(b) + "00"
	}
	return string(out)
}

// trocarIdentidadeComToken é o modo A quando o recurso é aberto por um token de uso
// único: cada identidade percorre a cadeia inteira (emitir → usar) com um token só dela.
func trocarIdentidadeComToken(ctx context.Context, c *http.Client, o opcoes, lim *limitador) error {
	if len(o.dono) == 0 {
		return fmt.Errorf("o modo de troca de identidade precisa de -dono: é ele quem emite o token de referência")
	}
	usar := func(token string, ident []string) (resposta, error) {
		p := comToken(o, token)
		r, ok := pedir(ctx, c, p, p.url, p.corpo, ident, lim)
		if !ok {
			return r, fmt.Errorf("o alvo não respondeu ao uso do token")
		}
		return r, nil
	}
	emitirDono := func() (string, error) {
		t, r, err := emitir(ctx, c, o, o.dono, lim)
		if err == nil && t == "" {
			err = fmt.Errorf("a emissão recusou o próprio -dono (%s)", r)
		}
		return t, err
	}

	t, err := emitirDono()
	if err != nil {
		return err
	}
	dono, err := usar(t, o.dono)
	if err != nil {
		return err
	}
	diga("dono, token dele       : %s", dono)
	if !aceitou(dono) {
		return fmt.Errorf("o -dono não abriu o recurso com um token recém-emitido (%s): sem um \"sim\" não há com o que comparar", dono)
	}
	inval, err := usar(tokenInvalido(t), o.dono)
	if err != nil {
		return err
	}
	diga("dono, token inventado  : %s", inval)
	if inval.igual(dono) {
		diga("")
		diga("PARANDO: um token inventado abre o recurso igual ao verdadeiro. O token não decide nada")
		diga("aqui; teste o recurso no modo A comum, sem -emitir.")
		emit("log", evt{"msg": "oráculo inconclusivo: " + o.url + " responde igual a um token inventado"})
		return nil
	}

	achou := 0
	if len(o.como) > 0 {
		tc, re, err := emitir(ctx, c, o, o.como, lim)
		switch {
		case err != nil:
			return err
		case tc == "":
			diga("outro, emissão         : %s", re)
			if !recusou(re) {
				diga("  → isso não é recusa de acesso (limite ou erro do alvo): NÃO TESTADO.")
			} else {
				diga("  → a identidade de -como não emite token para este recurso.")
			}
		default:
			outro, err := usar(tc, o.como)
			if err != nil {
				return err
			}
			diga("outro, token dele      : %s", outro)
			if outro.igual(dono) {
				achou++
				relatar(o, "idor-confirmada", "high",
					"IDOR: outra identidade emite o token e lê o recurso de um terceiro",
					fmt.Sprintf("a identidade de -como emitiu o próprio token em %s e recebeu %s, igual à do dono (%s); "+
						"um token inventado recebe %s.", o.emitir, outro, dono, inval), o.url)
			}
		}
	}

	t, err = emitirDono()
	if err != nil {
		return err
	}
	anon, err := usar(t, nil)
	if err != nil {
		return err
	}
	diga("anônimo, token do dono : %s", anon)
	if anon.igual(dono) {
		achou++
		relatar(o, "token-ao-portador", "low",
			"o token sozinho abre o recurso, sem sessão",
			fmt.Sprintf("sem credencial nenhuma, só com o token, o alvo devolveu %s, igual à do dono (%s). Isso pode ser "+
				"o desenho de um link assinado e, sozinho, não é quebra de acesso. O que decide é se o token "+
				"continua valendo depois que quem o emitiu perde o acesso: rode com -guardar.", anon, dono), o.url)
		diga("")
		diga("O token vale ao portador. Próximo teste: -guardar, revogar o acesso e -apos-revogacao.")
	}
	if achou == 0 {
		diga("")
		diga("nada confirmado neste recurso.")
	}
	return nil
}

// guardado é o que a primeira fase deixa para a segunda. Não leva a credencial, mas leva
// tokens VIVOS: por isso o arquivo nasce 0600.
type guardado struct {
	Emitido   time.Time `json:"emitido"`
	URL       string    `json:"url"`
	Emitir    string    `json:"emitir"`
	SimStatus int       `json:"sim_status"`
	SimTam    int       `json:"sim_tam"`
	UsoUnico  bool      `json:"uso_unico"`
	ComSessao bool      `json:"com_sessao"`
	Tokens    []string  `json:"tokens"`
	TokenDono string    `json:"token_dono,omitempty"`
}

// guardarTokens é a fase 1, com a identidade ainda autorizada: mede o "sim", vê se o
// token é de uso único e guarda N sem usar.
func guardarTokens(ctx context.Context, c *http.Client, o opcoes, lim *limitador) error {
	if len(o.como) == 0 {
		return fmt.Errorf("-guardar precisa de -como: é a identidade que vai perder o acesso")
	}
	f, err := os.OpenFile(o.guardar, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("não criei %s (não sobrescrevo tokens guardados): %v", o.guardar, err)
	}
	gravou := false
	defer func() {
		f.Close()
		if !gravou {
			os.Remove(o.guardar)
		}
	}()

	novo := func(quem string, ident []string) (string, error) {
		t, r, err := emitir(ctx, c, o, ident, lim)
		if err == nil && t == "" {
			err = fmt.Errorf("a emissão recusou %s (%s): a fase 1 roda ANTES da revogação", quem, r)
		}
		return t, err
	}
	t, err := novo("-como", o.como)
	if err != nil {
		return err
	}
	p := comToken(o, t)
	var ident []string // de quem é a sessão que acompanha o token; nil = nenhuma
	sim, ok := pedir(ctx, c, p, p.url, p.corpo, ident, lim)
	if ok && !aceitou(sim) {
		diga("token sem sessão       : %s", sim)
		if t, err = novo("-como", o.como); err != nil {
			return err
		}
		ident, p = o.como, comToken(o, t)
		sim, ok = pedir(ctx, c, p, p.url, p.corpo, ident, lim)
	}
	if !ok || !aceitou(sim) {
		return fmt.Errorf("o token recém-emitido não abriu o recurso, nem com a sessão de -como (%s): "+
			"sem um \"sim\" não há com o que comparar", sim)
	}
	diga("sim (token novo)       : %s", sim)
	repetida, ok := pedir(ctx, c, p, p.url, p.corpo, ident, lim)
	if !ok {
		return fmt.Errorf("o alvo não respondeu ao segundo uso do token")
	}
	unico := !aceitou(repetida)
	diga("mesmo token, 2ª vez    : %s", repetida)

	g := guardado{Emitido: time.Now().UTC(), URL: o.url, Emitir: o.emitir,
		SimStatus: sim.status, SimTam: sim.tam, UsoUnico: unico, ComSessao: ident != nil}
	vistos := map[string]bool{t: true}
	for i := 0; i < o.quantos; i++ {
		t, err := novo("-como", o.como)
		if err != nil {
			if len(g.Tokens) == 0 {
				return err
			}
			diga("parei em %d token(s): %v", len(g.Tokens), err)
			break
		}
		if !vistos[t] {
			vistos[t] = true
			g.Tokens = append(g.Tokens, t)
		}
	}
	if len(g.Tokens) == 0 {
		if unico {
			return fmt.Errorf("a emissão devolve sempre o mesmo token, que já foi gasto: não há o que guardar")
		}
		g.Tokens = []string{t}
	}
	if len(o.dono) > 0 {
		if g.TokenDono, err = novo("-dono", o.dono); err != nil {
			return err
		}
	}
	if err := json.NewEncoder(f).Encode(g); err != nil {
		return fmt.Errorf("não gravei %s: %v", o.guardar, err)
	}
	gravou = true
	diga("")
	diga("%d token(s) guardado(s), sem uso, em %s", len(g.Tokens), o.guardar)
	if g.TokenDono == "" {
		diga("(sem -dono: se todos forem recusados depois, não dá para separar revogação de expiração)")
	}
	diga("Agora: 1) tire o acesso dessa identidade; 2) crie um dado novo com um texto só seu;")
	diga("3) repita este comando com -apos-revogacao no lugar de -guardar, e some -marca '<texto do dado novo>'")
	emit("log", evt{"msg": fmt.Sprintf("%d token(s) guardado(s) em %s; uso único: %v", len(g.Tokens), o.guardar, unico)})
	return nil
}

// usarGuardados é a fase 2. Só conclui com três controles: a emissão agora RECUSA a
// identidade (a revogação aconteceu), um token inventado é recusado, e, se houver, o
// token do dono ainda abre (não foi expiração).
func usarGuardados(ctx context.Context, c *http.Client, o opcoes, lim *limitador) error {
	if len(o.como) == 0 {
		return fmt.Errorf("-apos-revogacao precisa de -como, com a MESMA identidade da fase 1: sem ela não há como " +
			"provar que o acesso foi mesmo revogado")
	}
	b, err := os.ReadFile(o.apos)
	if err != nil {
		return err
	}
	var g guardado
	if err := json.Unmarshal(b, &g); err != nil || len(g.Tokens) == 0 {
		return fmt.Errorf("%s não é um arquivo de -guardar", o.apos)
	}
	if o.url != g.URL || o.emitir != g.Emitir {
		return fmt.Errorf("-u e -emitir não são os da fase 1 (%s e %s)", g.URL, g.Emitir)
	}
	usar := func(token string, ident []string) (resposta, error) {
		if !g.ComSessao {
			ident = nil
		}
		p := comToken(o, token)
		r, ok := pedir(ctx, c, p, p.url, p.corpo, ident, lim)
		if !ok {
			return r, fmt.Errorf("o alvo não respondeu ao uso do token")
		}
		return r, nil
	}
	inconclusivo := func(msg string) error {
		diga("")
		diga("INCONCLUSIVO: %s", msg)
		emit("log", evt{"msg": "oráculo inconclusivo: " + msg})
		return nil
	}

	r, ok := pedir(ctx, c, opcoes{metodo: o.emitirMetodo, maxCorpo: o.maxCorpo, comum: semToken(o.comum)}, o.emitir, o.emitirCorpo, o.como, lim)
	if !ok {
		return fmt.Errorf("a emissão (%s) não respondeu", o.emitir)
	}
	diga("emissão, após revogação: %s", r)
	if aceitou(r) {
		return inconclusivo("a identidade AINDA emite token. Ou a revogação não foi feita, ou ela não alcança " +
			"a emissão, o que é outra falha: confirme no alvo que o acesso saiu e teste a emissão no modo A.")
	}
	if !recusou(r) {
		return inconclusivo("a emissão respondeu limite ou erro do alvo, não uma recusa de acesso.")
	}
	inval, err := usar(tokenInvalido(g.Tokens[0]), o.como)
	if err != nil {
		return err
	}
	diga("token inventado        : %s", inval)
	if aceitou(inval) {
		return inconclusivo("um token inventado também é aceito: o token não decide nada neste recurso.")
	}

	idade := time.Since(g.Emitido).Round(time.Second)
	freados := 0
	for i, t := range g.Tokens {
		r, err := usar(t, o.como)
		if err != nil {
			return err
		}
		diga("token guardado %-8d: %s", i+1, r)
		if !aceitou(r) {
			if !recusou(r) {
				freados++
			}
			continue
		}
		sev, extra := "med", "Sem -marca não está provado que o conteúdo inclui dado criado DEPOIS da revogação."
		if o.marca != "" {
			if strings.Contains(string(r.corpo), o.marca) {
				sev = "high"
				extra = fmt.Sprintf("A resposta contém %q, dado criado depois da revogação: o acesso alcança dado novo.", o.marca)
			} else {
				extra = fmt.Sprintf("O texto %q NÃO apareceu na resposta: o token pode dar só o retrato antigo.", o.marca)
			}
		}
		diga("")
		diga("AUTORIZAÇÃO OBSOLETA: o token emitido antes da revogação ainda abre o recurso. %s", extra)
		relatar(o, "autorizacao-obsoleta", sev,
			"token emitido antes da revogação continua dando acesso",
			fmt.Sprintf("a identidade de -como já é recusada na emissão, mas um token que ela guardou há %s devolveu %s "+
				"(antes da revogação: %d, %d bytes); um token inventado recebe %s. Restam %d token(s) guardado(s). %s",
				idade, r, g.SimStatus, g.SimTam, inval, len(g.Tokens)-i-1, extra), o.url)
		return nil
	}
	if freados > 0 {
		return inconclusivo(fmt.Sprintf("%d token(s) receberam limite ou erro do alvo, não recusa.", freados))
	}
	if g.TokenDono == "" {
		return inconclusivo(fmt.Sprintf("os tokens guardados foram recusados, mas eles têm %s: sem um token do -dono "+
			"da mesma hora, não dá para separar revogação de expiração.", idade))
	}
	if g.ComSessao && len(o.dono) == 0 {
		return inconclusivo("os tokens foram recusados, e o controle com o token do dono exige a sessão dele: repita com -dono.")
	}
	d, err := usar(g.TokenDono, o.dono)
	if err != nil {
		return err
	}
	diga("token do dono, mesma hora: %s", d)
	if !aceitou(d) {
		return inconclusivo("o token do dono, da mesma hora, também foi recusado: parece expiração. Repita mais rápido.")
	}
	diga("")
	diga("nada confirmado: a revogação alcança os tokens já emitidos neste recurso (o do dono segue valendo).")
	return nil
}

func semToken(hs listaFlag) (out listaFlag) {
	for _, h := range hs {
		if !strings.Contains(h, marcadorToken) {
			out = append(out, h)
		}
	}
	return out
}
