package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

func novoNonce() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

type achado struct {
	Variante string
	Classe   classe
	Forma    string
	Por      string
	Veredito string
	Prova    string
	Nonce    string
	Env      *resposta
	Canon    *resposta
	Ctrl     *resposta
	Extra    *resposta
	Local    string
	MesmoFio bool
	Seq      int64
	Dur      time.Duration
	Erro     string
	Req1     []byte
	Req2     []byte
}

func sondar(ctx context.Context, a *alvo, o *opcoes, lim *limitador, c *controles, v variante) *achado {
	t0 := time.Now()
	ac := &achado{Variante: v.Nome, Classe: v.Classe, Forma: v.Forma, Por: v.Por, Nonce: novoNonce()}

	ctrl, err := controlePositivo(ctx, a, o, lim, ac.Nonce, v.MetodoNonce, v.CorpoNonce)
	if err != nil && ctrl == nil {
		ac.Veredito, ac.Erro = "erro", "controle positivo: "+err.Error()
		ac.Dur = time.Since(t0)
		return ac
	}
	ac.Ctrl = ctrl

	if err := lim.esperar(ctx); err != nil {
		ac.Veredito, ac.Erro = "erro", err.Error()
		return ac
	}
	cx, err := discar(ctx, a, o, []string{"http/1.1"})
	if err != nil {
		ac.Veredito, ac.Erro = "erro", "conexão: "+err.Error()
		ac.Dur = time.Since(t0)
		return ac
	}
	defer cx.fechar()
	antes := cx.seq
	ac.Local, ac.Seq = cx.local, cx.seq

	ac.Req1 = v.Sonda(a, o, ac.Nonce)
	ac.Req2 = requisicaoCanonica(a, o, "2")

	if o.sequencial {
		if err := cx.escrever(ac.Req1, o.timeout); err != nil {
			ac.Veredito, ac.Erro = "erro", "escrita #1: "+err.Error()
			return ac
		}
		ac.Env, _ = cx.ler(o.timeout, o.maxCorpo, false)
		lim.observar(ac.Env)
		if err := cx.escrever(ac.Req2, o.timeout); err != nil {
			ac.Veredito, ac.Erro = "erro", "escrita #2: "+err.Error()
			return ac
		}
	} else {
		var junto bytes.Buffer
		junto.Write(ac.Req1)
		junto.Write(ac.Req2)
		if err := cx.escrever(junto.Bytes(), o.timeout); err != nil {
			ac.Veredito, ac.Erro = "erro", "escrita: "+err.Error()
			return ac
		}
		ac.Env, _ = cx.ler(o.timeout, o.maxCorpo, false)
		lim.observar(ac.Env)
	}
	ac.Canon, _ = cx.ler(o.espera, o.maxCorpo, false)
	lim.observar(ac.Canon)
	if cx.sobrou(300 * time.Millisecond) {
		ac.Extra, _ = cx.ler(time.Second, o.maxCorpo, false)
	}

	ac.MesmoFio = cx.seq == antes && cx.c.LocalAddr().String() == ac.Local
	ac.Veredito, ac.Prova = julgar(ac, c)
	ac.Dur = time.Since(t0)
	return ac
}

func julgar(ac *achado, c *controles) (string, string) {
	n := ac.Nonce

	tres := ac.Extra != nil

	if temNonce(ac.Canon, n) {
		if tres {
			return "nada", "a resposta à requisição #2 traz o nonce " + n + ", MAS vieram três " +
				"respostas para as duas requisições enviadas: um servidor único que enquadrou " +
				"tudo pelo Content-Length e respondeu à fila daria este mesmo retrato. " +
				"Isso é pipelining, e pipelining não é contrabando. Para desempatar, confira " +
				"quantos hops existem e repita com -seq -c 1"
		}
		return "confirmado", "a resposta à requisição #2 (um GET limpo, sem nada de estranho) " +
			"traz o nonce " + n + ", que só o prefixo contrabandeado pediu — e vieram DUAS " +
			"respostas para as duas requisições, então a fila está fora de fase, não em pipeline"
	}
	if temNonce(ac.Extra, n) {
		return "nada", "o nonce " + n + " voltou numa TERCEIRA resposta. Três respostas para " +
			"duas requisições é o retrato do pipelining comum (o alvo leu tudo o que mandamos, " +
			"inclusive o prefixo, como requisições normais) — não vale como prova de contrabando"
	}
	if temNonce(ac.Env, n) {
		if ac.Ctrl != nil && ac.Env.assinatura() == ac.Ctrl.assinatura() {
			return "confirmado", "a resposta à requisição #1 é idêntica (" + ac.Env.assinatura() +
				") à de /" + n + " numa conexão limpa: a fila de respostas saiu de fase"
		}
		return "nada", "o nonce " + n + " voltou na resposta à requisição #1, mas a requisição #1 " +
			"o CARREGAVA (no corpo e no X-Desync-Marker): alvo que ecoa o que recebe devolve o " +
			"nonce sem dessincronia nenhuma. A resposta não bate com a de /" + n + " pela porta " +
			"da frente (" + ac.Env.assinatura() + " ≠ " + assinaturaDe(ac.Ctrl) + "), então isto " +
			"NÃO é prova — é eco"
	}

	if ac.Canon != nil && ac.Ctrl != nil && c.Canon != nil && c.Estavel && !tres {
		if ac.Canon.assinatura() == ac.Ctrl.assinatura() && ac.Canon.assinatura() != c.Canon.assinatura() {
			return "confirmado", fmt.Sprintf(
				"a resposta à requisição #2 é idêntica (%s) à que o alvo dá a /%s numa conexão limpa, "+
					"e diferente da resposta ao mesmo GET (%s): quem respondeu à #2 foi o prefixo",
				ac.Canon.assinatura(), n, c.Canon.assinatura())
		}
	}

	if ac.Env != nil && (ac.Env.Status == 400 || ac.Env.Status == 411 || ac.Env.Status == 413 || ac.Env.Status == 501) {
		return "defendido", fmt.Sprintf("a borda respondeu %d à requisição ambígua e não a encaminhou",
			ac.Env.Status)
	}
	if ac.Env != nil && ac.Env.Fecha {
		return "defendido", "a borda fechou a conexão em vez de encaminhar a requisição ambígua"
	}
	if ac.Canon != nil && (ac.Canon.Status == 400 || ac.Canon.Status == 431 || ac.Canon.Status == 501) {
		return "defendido", fmt.Sprintf("a requisição #2 foi absorvida pelo enquadramento da #1 e o "+
			"resultado tomou %d: o parser recusou a ambiguidade em vez de fabricar uma requisição",
			ac.Canon.Status)
	}
	if ac.Env != nil && (ac.Env.Status == 429 || ac.Env.Status == 503) {
		return "nada", "o alvo freou a sonda (429/503): esta variante NÃO foi testada"
	}

	if tres {
		return "nada", "vieram 3 respostas para 2 requisições e nenhuma traz o nonce: o alvo leu o " +
			"prefixo como requisição normal em pipeline, que é o comportamento correto de quem " +
			"não foi enganado sobre onde o corpo terminava"
	}
	if ac.Canon == nil && ac.Env != nil {
		if !c.Reusa {
			return "nada", "a resposta à requisição #2 não chegou, mas o controle de reuso já dizia que a borda não enfileira"
		}
		return "indicio", "a requisição #2 ficou sem resposta numa conexão em que o controle provou " +
			"que duas requisições normais voltam: a fila engoliu a segunda"
	}
	if ac.Canon != nil && c.Canon != nil && c.Estavel &&
		ac.Canon.Status != 429 && ac.Canon.Status != 503 &&
		ac.Canon.assinatura() != c.Canon.assinatura() {
		return "indicio", fmt.Sprintf(
			"o MESMO GET canônico voltou %s na conexão envenenada e %s nas %d leituras de controle",
			ac.Canon.assinatura(), c.Canon.assinatura(), len(c.Assinaturas))
	}
	return "nada", ""
}

func assinaturaDe(r *resposta) string {
	if r == nil {
		return "sem-controle"
	}
	return r.assinatura()
}

func temNonce(r *resposta, n string) bool {
	if r == nil {
		return false
	}
	if bytes.Contains(r.Corpo, []byte(n)) {
		return true
	}
	for _, kv := range r.Cab {
		if strings.Contains(kv[1], n) || strings.Contains(kv[0], n) {
			return true
		}
	}
	return false
}

func sondarDowngrade(ctx context.Context, a *alvo, o *opcoes, lim *limitador, c *controles, v varianteH2) *achado {
	t0 := time.Now()
	ac := &achado{Variante: v.Nome, Classe: v.Classe, Por: v.Por, Nonce: novoNonce()}

	ctrl, err := controlePositivo(ctx, a, o, lim, ac.Nonce, "GET", 0)
	if err != nil && ctrl == nil {
		ac.Veredito, ac.Erro = "erro", "controle positivo: "+err.Error()
		return ac
	}
	ac.Ctrl = ctrl
	if err := lim.esperar(ctx); err != nil {
		ac.Veredito, ac.Erro = "erro", err.Error()
		return ac
	}
	env, canon, cx, err := sondarH2(ctx, a, o, v, ac.Nonce)
	if cx != nil {
		ac.Local = cx.local
		defer cx.fechar()
	}
	if err != nil {
		ac.Veredito, ac.Erro = "erro", err.Error()
		ac.Dur = time.Since(t0)
		return ac
	}
	ac.Env, ac.Canon = env.paraResposta(), canon.paraResposta()
	ac.MesmoFio = true
	ac.Veredito, ac.Prova = julgar(ac, c)
	if ac.Veredito == "confirmado" {
		ac.Prova += " — e as duas requisições viajaram como streams 1 e 3 da MESMA conexão HTTP/2"
	}
	ac.Dur = time.Since(t0)
	return ac
}

type medidaTempo struct {
	Base    []time.Duration
	CLTE    []time.Duration
	TECL    []time.Duration
	Teto    time.Duration
	Vered   string
	Detalhe string
}

func oraculoTempo(ctx context.Context, a *alvo, o *opcoes, lim *limitador) *medidaTempo {
	m := &medidaTempo{Teto: o.espera}
	uma := func(req []byte) time.Duration {
		if err := lim.esperar(ctx); err != nil {
			return 0
		}
		cx, err := discar(ctx, a, o, []string{"http/1.1"})
		if err != nil {
			return 0
		}
		defer cx.fechar()
		t := time.Now()
		if err := cx.escrever(req, o.timeout); err != nil {
			return 0
		}
		r, _ := cx.ler(o.espera, 4096, false)
		lim.observar(r)
		if r == nil {
			return o.espera
		}
		return time.Since(t)
	}
	for i := 0; i < o.rodadas; i++ {
		if d := uma(tempoBase(a, o)); d > 0 {
			m.Base = append(m.Base, d)
		}
		if d := uma(tempoCLTE(a, o)); d > 0 {
			m.CLTE = append(m.CLTE, d)
		}
		if d := uma(tempoBase(a, o)); d > 0 {
			m.Base = append(m.Base, d)
		}
		if d := uma(tempoTECL(a, o)); d > 0 {
			m.TECL = append(m.TECL, d)
		}
		if ctx.Err() != nil {
			break
		}
	}
	m.julgar()
	return m
}

func dur(d time.Duration) time.Duration {
	if d < time.Millisecond {
		return d.Round(10 * time.Microsecond)
	}
	return d.Round(time.Millisecond)
}

func (m *medidaTempo) julgar() {
	if len(m.Base) < 2 || len(m.CLTE) < 1 || len(m.TECL) < 1 {
		m.Vered = "invalido"
		m.Detalhe = "não houve medição suficiente para formar uma distribuição de base"
	}
	base, pior := mediana(m.Base), maxDur(m.Base)
	limiar := pior*3 + 200*time.Millisecond
	clte, tecl := mediana(m.CLTE), mediana(m.TECL)
	pendCL, pendTE := clte >= limiar, tecl >= limiar
	switch {
	case m.Vered == "invalido":
	case pendCL && pendTE:
		m.Vered = "invalido"
		m.Detalhe = fmt.Sprintf("as DUAS direções penduraram (CL.TE %s, TE.CL %s) contra base %s: "+
			"isso é alvo lento ou que segura toda requisição com corpo, não dessincronia",
			dur(clte), dur(tecl), dur(base))
	case pendCL:
		m.Vered = "indicio-cl.te"
		m.Detalhe = fmt.Sprintf("CL.TE pendurou (mediana %s) e TE.CL não (%s), contra base %s "+
			"(pior base %s, limiar %s)", dur(clte), dur(tecl),
			dur(base), dur(pior), dur(limiar))
	case pendTE:
		m.Vered = "indicio-te.cl"
		m.Detalhe = fmt.Sprintf("TE.CL pendurou (mediana %s) e CL.TE não (%s), contra base %s "+
			"(pior base %s, limiar %s)", dur(tecl), dur(clte),
			dur(base), dur(pior), dur(limiar))
	default:
		m.Vered = "nada"
		m.Detalhe = fmt.Sprintf("nenhuma direção pendurou: base %s, CL.TE %s, TE.CL %s",
			dur(base), dur(clte), dur(tecl))
	}
}
