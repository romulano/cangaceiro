package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

type leitura struct {
	Estado   string
	Fonte    string
	Age      int
	AgeOK    bool
	XCache   string
	CC       string
	Vary     []string
	TTL      int
	TTLOK    bool
	Presente bool
	Resp     *resposta
}

var hdrsBorda = []string{"Age", "X-Cache", "X-Cache-Status", "Cf-Cache-Status",
	"X-Varnish", "Via", "X-Served-By", "X-Cache-Hits", "X-Vercel-Cache",
	"X-Drupal-Cache", "X-Proxy-Cache", "X-Fastly-Request-Id", "Cdn-Cache",
	"X-Nc", "X-Iinfo", "X-Rack-Cache", "Fastly-Debug-Digest"}

func lerEstado(h http.Header) leitura {
	l := leitura{Estado: "indeterminado"}
	if h == nil {
		return l
	}
	for _, k := range hdrsBorda {
		if h.Get(k) != "" {
			l.Presente = true
			break
		}
	}
	l.XCache = strings.TrimSpace(h.Get("X-Cache"))
	if l.XCache == "" {
		l.XCache = strings.TrimSpace(h.Get("X-Cache-Status"))
	}
	if l.XCache == "" {
		l.XCache = strings.TrimSpace(h.Get("X-Proxy-Cache"))
	}
	l.CC = strings.TrimSpace(h.Get("Cache-Control"))
	if v := strings.TrimSpace(h.Get("Age")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			l.Age, l.AgeOK = n, true
			l.Presente = true
		}
	}
	for _, v := range h.Values("Vary") {
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				l.Vary = append(l.Vary, p)
			}
		}
	}
	if n, ok := diretivaSeg(l.CC, "s-maxage"); ok {
		l.TTL, l.TTLOK = n, true
	} else if n, ok := diretivaSeg(l.CC, "max-age"); ok {
		l.TTL, l.TTLOK = n, true
	}

	if v := strings.ToUpper(strings.TrimSpace(h.Get("Cf-Cache-Status"))); v != "" {
		l.Presente = true
		switch v {
		case "HIT", "REVALIDATED", "STALE", "UPDATING":
			l.Estado, l.Fonte = "hit", "CF-Cache-Status: "+v
			return l
		case "MISS", "EXPIRED", "BYPASS", "DYNAMIC", "NONE/UNKNOWN", "NONE":
			l.Estado, l.Fonte = "miss", "CF-Cache-Status: "+v
			return l
		}
	}
	for _, k := range []string{"X-Vercel-Cache", "X-Drupal-Cache", "X-Rack-Cache", "Cdn-Cache"} {
		if v := strings.ToUpper(strings.TrimSpace(h.Get(k))); v != "" {
			l.Presente = true
			if strings.Contains(v, "HIT") && !strings.Contains(v, "MISS") {
				l.Estado, l.Fonte = "hit", k+": "+v
				return l
			}
			if strings.Contains(v, "MISS") || strings.Contains(v, "STALE") || v == "BYPASS" {
				l.Estado, l.Fonte = "miss", k+": "+v
				return l
			}
		}
	}
	if l.XCache != "" {
		l.Presente = true
		toks := strings.Split(l.XCache, ",")
		ult := strings.ToUpper(strings.TrimSpace(toks[len(toks)-1]))
		switch {
		case strings.HasPrefix(ult, "HIT"):
			l.Estado, l.Fonte = "hit", "X-Cache: "+l.XCache+" (último token)"
			return l
		case strings.HasPrefix(ult, "MISS"), strings.HasPrefix(ult, "EXPIRED"),
			strings.HasPrefix(ult, "BYPASS"), strings.HasPrefix(ult, "STALE"),
			strings.HasPrefix(ult, "UPDATING"), strings.HasPrefix(ult, "REVALIDATED"):
			l.Estado, l.Fonte = "miss", "X-Cache: "+l.XCache+" (último token)"
			if strings.HasPrefix(ult, "REVALIDATED") {
				l.Estado, l.Fonte = "hit", "X-Cache: "+l.XCache+" (revalidado)"
			}
			return l
		}
	}
	if v := strings.TrimSpace(h.Get("X-Cache-Hits")); v != "" {
		l.Presente = true
		if n, err := strconv.Atoi(strings.TrimSpace(strings.Split(v, ",")[0])); err == nil {
			if n > 0 {
				l.Estado, l.Fonte = "hit", "X-Cache-Hits: "+v
			} else {
				l.Estado, l.Fonte = "miss", "X-Cache-Hits: "+v
			}
			return l
		}
	}
	if v := strings.TrimSpace(h.Get("X-Varnish")); v != "" {
		l.Presente = true
		if len(strings.Fields(v)) >= 2 {
			l.Estado, l.Fonte = "hit", "X-Varnish: "+v+" (dois xid)"
		} else {
			l.Estado, l.Fonte = "miss", "X-Varnish: "+v+" (um xid)"
		}
		return l
	}
	if l.AgeOK {
		if l.Age > 0 {
			l.Estado, l.Fonte = "hit", "Age: "+strconv.Itoa(l.Age)
		} else {
			l.Estado, l.Fonte = "miss", "Age: 0"
		}
		return l
	}
	if h.Get("Via") != "" || h.Get("X-Served-By") != "" {
		l.Presente = true
		l.Fonte = "borda presente, estado não declarado"
	}
	return l
}

func diretivaSeg(cc, nome string) (int, bool) {
	for _, p := range strings.Split(cc, ",") {
		p = strings.TrimSpace(strings.ToLower(p))
		if strings.HasPrefix(p, nome+"=") {
			if n, err := strconv.Atoi(strings.TrimSpace(p[len(nome)+1:])); err == nil {
				return n, true
			}
		}
	}
	return 0, false
}

func temVaryEstrela(v []string) bool {
	for _, x := range v {
		if strings.TrimSpace(x) == "*" {
			return true
		}
	}
	return false
}

func varyContem(v []string, nome string) bool {
	for _, x := range v {
		if strings.EqualFold(strings.TrimSpace(x), nome) {
			return true
		}
	}
	return false
}

type calibragem struct {
	TemCache      bool
	ModoBuster    string
	PorConexao    bool
	Estavel       bool
	EstavelOrigem bool
	TTL           int
	TTLOK         bool
	TTLObs        int
	TTLExpirou    bool
	Vary          []string
	Motivo        string
	Fatal         string
	Fonte         string
}

func (a *app) limpa(ctx context.Context, u string, ip string, fase string) (*resposta, leitura, error) {
	r, err := a.cli.fazer(ctx, sonda{Metodo: "GET", URL: u, IP: ip})
	if err != nil {
		return nil, leitura{}, err
	}
	l := lerEstado(r.Hdr)
	l.Resp = r
	if ip != "" {
		a.marcarIP(ip)
	}
	e := evt{"url": u, "fase": fase, "estado": l.Estado, "conn": "nova", "ms": r.MS,
		"status": r.Status, "len": r.Bytes}
	if l.AgeOK {
		e["age"] = l.Age
	}
	if l.XCache != "" {
		e["xcache"] = l.XCache
	}
	if l.CC != "" {
		e["cc"] = l.CC
	}
	if len(l.Vary) > 0 {
		e["vary"] = strings.Join(l.Vary, ", ")
	}
	if l.TTLOK {
		e["ttl_s"] = l.TTL
	}
	if ip != "" {
		e["ip"] = ip
	}
	if b := a.busterDe(u); b != "" {
		e["buster"] = b
	}
	emit("cachecheck", e)
	return r, l, nil
}

func (a *app) busterDe(u string) string {
	for _, b := range a.busters {
		if strings.Contains(u, b) {
			return b
		}
	}
	return ""
}

func (a *app) calibrar(ctx context.Context) *calibragem {
	c := &calibragem{ModoBuster: a.o.buster}
	modos := []string{"query", "path"}
	if a.o.buster != "auto" {
		modos = []string{a.o.buster}
		if a.o.buster == "both" {
			modos = []string{"both"}
		}
	}
	for _, modo := range modos {
		res := a.calibrarModo(ctx, modo, c)
		if ctx.Err() != nil {
			c.Motivo = "interrompido antes de calibrar"
			return c
		}
		if res {
			c.ModoBuster = modo
			c.TemCache = true
			return c
		}
		if c.Motivo == "chave sem query" && len(modos) > 1 {
			a.aviso("a query NÃO entra na chave do cache: o buster migra para o caminho")
			a.finding("cache-chave-sem-query", "info", "a query não entra na chave do cache",
				"o buster B em ?hcp= não produziu MISS: duas URLs diferentes na query caem "+
					"na mesma entrada. O buster migra para o caminho (;hcp=<hex>).", "", nil)
			continue
		}
		break
	}
	if c.Motivo == "" {
		c.Motivo = "não consegui provar cache alcançável"
	}
	return c
}

func (a *app) calibrarModo(ctx context.Context, modo string, c *calibragem) bool {
	bA, bB := a.novoBuster(), a.novoBuster()
	uA := a.comBuster(a.alvoCal, modo, bA)
	uB := a.comBuster(a.alvoCal, modo, bB)

	ip := a.o.pin
	r1, l1, err := a.limpa(ctx, uA, ip, "antes")
	if err != nil {
		c.Motivo = "a primeira leitura falhou: " + err.Error()
		if ctx.Err() == nil {
			c.Fatal = "o alvo não respondeu à primeira leitura: " + err.Error()
		}
		return false
	}
	if r1.Status == 429 || r1.Status == 503 {
		c.Motivo = "o alvo respondeu " + strconv.Itoa(r1.Status) + " já na calibragem (rate limit)"
		return false
	}
	r2, l2, err := a.limpa(ctx, uA, ip, "limpa")
	if err != nil {
		c.Motivo = "a segunda leitura falhou: " + err.Error()
		return false
	}
	c.Vary = l2.Vary
	c.TTL, c.TTLOK = l2.TTL, l2.TTLOK
	c.Fonte = l2.Fonte
	c.Estavel = normalizar(r1.Corpo, bA) == normalizar(r2.Corpo, bA)

	if temVaryEstrela(l2.Vary) {
		c.Motivo = "Vary: * — cada requisição tem chave própria, não há entrada compartilhada para envenenar"
		return false
	}

	estado := l2.Estado
	if estado != "hit" && l1.AgeOK && l2.AgeOK && l2.Age > l1.Age {
		estado = "hit"
		c.Fonte = fmt.Sprintf("Age crescente (%d → %d)", l1.Age, l2.Age)
	}
	if estado != "hit" && !l2.Presente && !c.Estavel {
		c.Motivo = "nenhum cabeçalho de borda e o corpo muda a cada leitura: não há cache aqui, não há o que envenenar"
		return false
	}
	if estado != "hit" && !l2.Presente && c.Estavel {
		c.Motivo = "cache-indeterminado: sem cabeçalho de borda e com corpo idêntico entre leituras, " +
			"uma página cacheada e uma página estática são indistinguíveis"
		return false
	}
	if estado != "hit" {
		bC := a.novoBuster()
		uC := a.comBuster(a.alvoCal, modo, bC)
		x1, x2, err := a.cli.duasNaMesmaConexao(ctx, sonda{Metodo: "GET", URL: uC, IP: ip})
		if err == nil && x1 != nil && x2 != nil {
			e2 := lerEstado(x2.Hdr)
			emit("cachecheck", evt{"url": uC, "fase": "sonda", "estado": e2.Estado,
				"conn": "reuso", "status": x2.Status, "ms": x2.MS, "buster": bC})
			if e2.Estado == "hit" {
				c.PorConexao = true
				a.finding("cache-por-conexao", "info", "o HIT só aparece na MESMA conexão TCP",
					"o cache é por nó ou por processo: toda leitura limpa vai bater noutro lugar "+
						"e um negativo desta execução não vale nada. Fixe o nó com -pin <ip> ou aumente -reads.",
					a.o.url, nil)
			}
		}
		c.Motivo = "não houve HIT numa conexão nova para a mesma URL (fonte lida: " + naoVazio(l2.Fonte, "nenhuma") + ")"
		return false
	}

	rB, lB, err := a.limpa(ctx, uB, ip, "sonda")
	if err != nil {
		c.Motivo = "a leitura do buster B falhou: " + err.Error()
		return false
	}
	c.EstavelOrigem = normalizar(r1.Corpo, bA) == normalizar(rB.Corpo, bB)

	estB := lB.Estado
	if estB == "hit" || (c.Estavel && estB == "indeterminado" && normalizar(rB.Corpo, bB) == normalizar(r2.Corpo, bA) && lB.AgeOK && lB.Age > 0) {
		c.Motivo = "chave sem query"
		if modo != "query" {
			c.Motivo = "o buster no caminho também não separou entradas: toda medição seria cruzada"
		}
		return false
	}
	c.TemCache = true

	if delta, expirou, ok := a.mediuTTL(ctx, uA, 2*time.Second); ok || expirou {
		c.TTLObs, c.TTLExpirou = delta, expirou
		if expirou || delta < 0 {
			a.leituraImediata = true
			a.aviso("a entrada de cache morreu em menos de 2s (HIT virou MISS, ou o Age caiu): " +
				"sem leitura imediata, todo negativo desta execução seria EXPIRAÇÃO, não ausência de bug — " +
				"as leituras limpas passam a sair todas de uma vez")
		}
	}
	if c.TTLOK && c.TTL <= 2 {
		a.aviso(fmt.Sprintf("TTL declarada de %ds: sem leitura imediata, todo negativo desta execução seria expiração, não ausência de bug", c.TTL))
		a.leituraImediata = true
	}
	return true
}

func naoVazio(s, alt string) string {
	if strings.TrimSpace(s) == "" {
		return alt
	}
	return s
}

func (a *app) controle2(ctx context.Context) (ok bool) {
	nonce := a.novoNonce()
	nome := "X-Hcp-Nao-Existe-" + a.novoBuster()[:6]
	u := a.comBuster(a.o.url, a.cal.ModoBuster, a.novoBuster())
	r, err := a.cli.fazer(ctx, sonda{Metodo: "GET", URL: u, Hdrs: [][2]string{{nome, nonce}}, IP: a.o.pin})
	if err != nil {
		a.aviso("controle 2 não pôde ser medido: " + err.Error())
		return true
	}
	if ok, onde := contemNonce(r, nonce); ok {
		a.finding("eco-de-cabecalho", "info", "o alvo ecoa cabeçalho arbitrário",
			"o nonce mandado em "+nome+" (um cabeçalho que não existe) voltou em "+onde+
				". O oráculo mediria o eco, não a chave do cache: a varredura de entrada não-chaveada fica suspensa.",
			a.o.url, nil)
		return false
	}
	return true
}

func (a *app) controle3(ctx context.Context) (ok bool, inconclusivo bool) {
	nonce := a.novoNonce()
	b := a.novoBuster()
	base := a.comBuster(a.o.url, a.cal.ModoBuster, b)
	inj := juntarParam(base, "hcpctl", nonce)
	r, err := a.cli.fazer(ctx, sonda{Metodo: "GET", URL: inj, IP: a.o.pin})
	if err != nil {
		a.aviso("controle 3 não pôde ser medido: " + err.Error())
		return true, true
	}
	refl, _ := contemNonce(r, nonce)
	if !refl {
		a.aviso("controle 3 inconclusivo: o parâmetro de controle não é refletido, então a persistência dele não pode ser medida")
		return true, true
	}
	u2 := a.comBuster(a.o.url, a.cal.ModoBuster, a.novoBuster())
	r2, _, err := a.limpa(ctx, u2, a.o.pin, "limpa")
	if err != nil {
		return true, true
	}
	if p, onde := contemNonce(r2, nonce); p {
		a.finding("cache-indeterminado", "info", "controle 3 falhou: entrada de cache compartilhada",
			"o nonce injetado por um parâmetro que ESTÁ na chave ("+"hcpctl"+") apareceu em "+onde+
				" numa leitura com outro buster. O que a varredura mediria seria eco ou entrada compartilhada, não envenenamento.",
			a.o.url, nil)
		return false, false
	}
	return true, false
}

func (a *app) limpezaFinal(ctx context.Context) {
	r, l, err := a.limpa(ctx, a.o.url, a.o.pin, "limpeza-final")
	if err != nil {
		a.aviso("limpeza final não pôde ser feita: " + err.Error() + " — confira à mão a URL sem buster")
		return
	}
	for _, n := range a.nonces {
		if ok, onde := contemNonce(r, n); ok {
			restante := ""
			if l.TTLOK {
				restante = fmt.Sprintf(" TTL declarada %ds, Age corrente %d → faltam ~%ds para expirar.",
					l.TTL, l.Age, max(0, l.TTL-l.Age))
			}
			msg := "VAZOU PARA A CHAVE REAL"
			fmt.Fprintf(os.Stderr, "\n*** %s ***\n", msg)
			a.finding("cache-envenenado-chave-real", "crit",
				"o valor injetado vazou para a URL SEM buster",
				"o nonce desta execução apareceu em "+onde+" na URL canônica, que é a que usuário real pede."+
					restante+" A ferramenta NÃO purga cache: invalidar é escrita na infraestrutura do alvo. "+
					"Avise o dono do programa AGORA e passe os comandos abaixo — a execução para aqui.",
				a.o.url, []string{
					"# leitura de conferência (não destrutiva):",
					"curl -s -D- -o /dev/null '" + a.o.url + "'",
					"# passo de expiração — AÇÃO DO DONO DO PROGRAMA, não minha:",
					"curl -X PURGE '" + a.o.url + "'   # ou o botão de purge do painel da CDN",
				})
			a.pararTudo = true
			return
		}
	}
}

func (a *app) mediuTTL(ctx context.Context, u string, d time.Duration) (delta int, expirou bool, ok bool) {
	_, l1, err := a.limpa(ctx, u, a.o.pin, "limpa")
	if err != nil {
		return 0, false, false
	}
	select {
	case <-ctx.Done():
		return 0, false, false
	case <-time.After(d):
	}
	_, l2, err := a.limpa(ctx, u, a.o.pin, "limpa")
	if err != nil {
		return 0, false, false
	}
	expirou = l1.Estado == "hit" && l2.Estado == "miss"
	if !l1.AgeOK || !l2.AgeOK {
		return 0, expirou, false
	}
	return l2.Age - l1.Age, expirou, true
}
