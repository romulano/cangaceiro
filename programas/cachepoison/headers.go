package main

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

var catalogoHdrs = []string{
	"X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Scheme", "X-Forwarded-Port",
	"X-Forwarded-Server", "X-Forwarded-Ssl", "X-Forwarded-Protocol", "X-Forwarded-Path",
	"X-Forwarded-Prefix", "X-Forwarded-Uri", "X-Forwarded-Method", "X-Forwarded",
	"Forwarded", "X-Host", "X-Http-Host-Override", "X-Original-Host", "X-Real-Host",
	"X-Server-Name", "X-Server-Host", "X-Backend-Host", "X-Origin-Host", "X-Orig-Host",
	"X-Proxy-Host", "X-Target-Host", "X-Frontend-Host", "X-Rewrite-Host",
	"X-Original-Server", "X-Vhost", "X-Custom-Host", "Base-Url", "X-Base-Url",
	"X-Amz-Cf-Host", "Cf-Host", "Fastly-Host", "Akamai-Origin-Hop",
	"X-Original-URL", "X-Rewrite-URL", "X-Override-URL", "X-Http-Path-Override",
	"X-Original-Uri", "X-Request-Uri", "Request-Uri", "X-Envoy-Original-Path",
	"X-Waf-Path", "X-Route", "X-Path-Info", "Destination",
	"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override",
	"X-Forwarded-For", "X-Real-IP", "X-Client-IP", "X-Originating-IP", "X-Remote-IP",
	"X-Remote-Addr", "X-Cluster-Client-IP", "Cf-Connecting-IP", "True-Client-IP",
	"Fastly-Client-Ip", "X-Azure-Clientip", "X-Azure-Socketip", "Client-Ip",
	"X-Coming-From", "Via", "X-Original-Forwarded-For", "X-Forwarded-Host-Original",
	"X-User", "X-Username", "X-User-Id", "X-Auth-User", "X-Remote-User", "X-Forwarded-User",
	"X-Authenticated-User", "X-Email", "X-Forwarded-Email", "X-Forwarded-Groups",
	"X-Consumer-Username", "X-Consumer-Id", "X-Anonymous-Consumer", "X-Credential-Identifier",
	"X-Tenant", "X-Tenant-Id", "X-Account-Id", "X-Org-Id", "X-Customer-Id",
	"Accept-Language", "X-Accept-Language", "X-Locale", "X-Lang", "X-Language",
	"X-Country", "X-Country-Code", "Cf-Ipcountry", "X-Geo-Country", "X-Currency",
	"X-Region", "X-Timezone", "X-Theme", "X-Skin", "X-Brand", "X-Site", "X-Site-Id",
	"X-Channel", "X-Store", "X-Store-Id", "X-Market",
	"X-Debug", "X-Debug-Token", "X-Debug-Mode", "X-Trace", "X-Request-Id",
	"X-Correlation-Id", "X-Amz-Trace-Id", "X-Api-Version", "X-Version", "X-App-Version",
	"X-Feature-Flags", "X-Experiment", "X-Ab-Test", "X-Preview", "X-Draft",
	"X-Csrf-Token", "X-Requested-With", "X-Prototype-Version", "X-Purpose",
	"X-Moz", "X-Wap-Profile", "Profile", "X-Roaming", "X-Operamini-Phone-Ua",
	"X-Device", "X-Device-Type", "X-Ua-Device", "Cloudfront-Is-Mobile-Viewer",
	"X-Nginx-Proxy", "X-Middleware-Prefetch", "X-Nextjs-Data", "X-Invoke-Path",
	"X-Sveltekit-Invalidated", "Sec-Purpose", "Surrogate-Capability", "Early-Data",
}

const (
	maxPorGrupo   = 40
	maxBytesGrupo = 6 * 1024
)

func carregarHdrs(arq string) ([]string, error) {
	f, err := os.Open(arq)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if temCRLF(l) {
			continue
		}
		out = append(out, l)
	}
	return out, sc.Err()
}

func fatiar(lista []string, tamNonce int) [][]string {
	var out [][]string
	cur := []string{}
	bytes := 0
	for _, h := range lista {
		custo := len(h) + tamNonce + 4
		if len(cur) >= maxPorGrupo || (bytes+custo > maxBytesGrupo && len(cur) > 0) {
			out = append(out, cur)
			cur, bytes = []string{}, 0
		}
		cur = append(cur, h)
		bytes += custo
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

func derrubado(status int) bool {
	switch status {
	case 400, 413, 414, 431, 494, 496, 502:
		return true
	}
	return false
}

func bissecao(grupos [][]string, sondar func(g []string) (sinal bool, caiu bool),
	registrarCaido func(h string)) []string {
	var achados []string
	fila := append([][]string{}, grupos...)
	for len(fila) > 0 {
		g := fila[0]
		fila = fila[1:]
		if len(g) == 0 {
			continue
		}
		sinal, caiu := sondar(g)
		if caiu {
			if len(g) == 1 {
				registrarCaido(g[0])
				continue
			}
			m := len(g) / 2
			fila = append(fila, g[:m], g[m:])
			continue
		}
		if !sinal {
			continue
		}
		if len(g) == 1 {
			achados = append(achados, g[0])
			continue
		}
		m := len(g) / 2
		fila = append(fila, g[:m], g[m:])
	}
	return achados
}

func (a *app) varrerHeaders(ctx context.Context) {
	lista := catalogoHdrs
	if a.o.hdrs != "" {
		l, err := carregarHdrs(a.o.hdrs)
		if err != nil {
			a.fatal("não consegui ler " + a.o.hdrs + ": " + err.Error())
		}
		lista = l
	}
	lista, repetidos := semRepetidos(lista)
	if repetidos > 0 {
		a.prog(fmt.Sprintf("%d cabeçalho(s) do catálogo eram o mesmo depois da canonicalização do HTTP "+
			"(X-HTTP-Method-Override e X-Http-Method-Override viajam idênticos no fio) — testados uma vez só", repetidos))
	}
	a.cob.HdrsTotal = len(lista)
	grupos := fatiar(lista, 16)
	a.prog(fmt.Sprintf("varredura de entrada não-chaveada: %d cabeçalhos em %d grupos (máx %d por grupo)",
		len(lista), len(grupos), maxPorGrupo))

	testados := map[string]bool{}
	sondar := func(g []string) (bool, bool) {
		if ctx.Err() != nil {
			return false, false
		}
		for _, h := range g {
			testados[h] = true
		}
		b, nonce := a.novoBuster(), a.novoNonce()
		u := a.comBuster(a.o.url, a.cal.ModoBuster, b)
		var hs [][2]string
		for _, h := range g {
			hs = append(hs, [2]string{h, nonce})
		}
		r, err := a.cli.fazer(ctx, sonda{Metodo: "GET", URL: u, Hdrs: hs, IP: a.o.pin})
		if err != nil {
			a.aviso(fmt.Sprintf("grupo de %d cabeçalhos falhou: %v", len(g), err))
			return false, len(g) > 1
		}
		if r.Status == 429 || r.Status == 503 {
			a.cob.RateLimited++
			return false, false
		}
		if derrubado(r.Status) {
			if a.o.verbose {
				a.prog(fmt.Sprintf("grupo de %d derrubado com %d — repartindo", len(g), r.Status))
			}
			return false, true
		}
		refl, _ := contemNonce(r, nonce)
		dif := r.Status != a.baseStatus
		if !dif && a.cal.EstavelOrigem {
			dif = normalizar(r.Corpo, b, nonce) != a.baseSig
		}
		if a.o.verbose {
			a.prog(fmt.Sprintf("grupo [%s%s] status=%d refletido=%v dif=%v",
				g[0], sufixoGrupo(g), r.Status, refl, dif))
		}
		return refl || dif, false
	}
	caidos := map[string]bool{}
	cands := bissecao(grupos, sondar, func(h string) {
		caidos[h] = true
		a.cob.HdrsDerrubados++
	})
	for h := range testados {
		if !caidos[h] {
			a.cob.HdrsTestados++
		}
	}
	if len(cands) == 0 {
		a.prog("nenhum cabeçalho do catálogo mudou a resposta")
		return
	}
	a.prog(fmt.Sprintf("%d candidato(s) isolado(s): %s — confirmando persistência", len(cands), strings.Join(cands, ", ")))
	for _, h := range cands {
		if ctx.Err() != nil || a.pararTudo {
			return
		}
		a.confirmarHeader(ctx, h)
	}
}

func semRepetidos(lista []string) ([]string, int) {
	visto := map[string]bool{}
	var out []string
	rep := 0
	for _, h := range lista {
		k := http.CanonicalHeaderKey(h)
		if visto[k] {
			rep++
			continue
		}
		visto[k] = true
		out = append(out, h)
	}
	return out, rep
}

func sufixoGrupo(g []string) string {
	if len(g) == 1 {
		return ""
	}
	return fmt.Sprintf(" +%d", len(g)-1)
}

func (a *app) confirmarHeader(ctx context.Context, hdr string) {
	nonce := a.novoNonce()
	uAntes := a.comBuster(a.o.url, a.cal.ModoBuster, a.novoBuster())

	antes, lAntes, err := a.limpa(ctx, uAntes, a.o.pin, "antes")
	if err != nil {
		a.aviso(hdr + ": a foto do antes falhou, não dá para confirmar: " + err.Error())
		return
	}
	if p, _ := contemNonce(antes, nonce); p {
		a.aviso(hdr + ": o nonce já estava na foto do antes — sonda descartada")
		return
	}
	if varyContem(lAntes.Vary, hdr) {
		a.finding("cache-entrada-chaveada", "info", hdr+" está no Vary: é entrada CHAVEADA",
			"a resposta declara Vary: "+strings.Join(lAntes.Vary, ", ")+" — este cabeçalho entra na chave, "+
				"logo não há entrada compartilhada a envenenar por ele. Isto não é achado.", uAntes, nil)
		return
	}

	b := a.novoBuster()
	u := a.comBuster(a.o.url, a.cal.ModoBuster, b)
	t0 := time.Now()
	inj, err := a.cli.fazer(ctx, sonda{Metodo: "GET", URL: u, Hdrs: [][2]string{{hdr, nonce}}, IP: a.o.pin})
	if err != nil {
		a.aviso(hdr + ": injeção falhou: " + err.Error())
		return
	}
	refl, onde := contemNonce(inj, nonce)
	injSig := normalizar(inj.Corpo, b, nonce)

	ll := a.lerLimpo(ctx, u, nonce)
	reads, hits, ipsLidos := ll.reads, ll.hits, ll.ips
	intervalo := int(time.Since(t0).Milliseconds())
	a.mu.Lock()
	if intervalo > a.cob.IntervaloMaxMs {
		a.cob.IntervaloMaxMs = intervalo
	}
	a.mu.Unlock()
	persistiu := hits > 0

	difPersistiu := false
	if !persistiu && a.cal.EstavelOrigem && injSig != a.baseSig {
		for _, r := range a.ultimasLimpas {
			if normalizar(r.Corpo, b, nonce) == injSig {
				difPersistiu = true
				break
			}
		}
	}

	e := evt{"input": hdr, "tipo": "header", "nonce": nonce, "buster": b,
		"refletido": refl, "persistiu": persistiu, "reads": reads, "reads_hit": hits,
		"intervalo_ms": intervalo}
	if onde != "" {
		e["onde"] = onde
	}
	if len(ipsLidos) > 0 {
		e["ips"] = ipsLidos
	}
	if ll.fonte != "" {
		e["hit_estado"] = ll.fonte
	}
	if ll.ageOK {
		e["hit_age"] = ll.ageMax
	}
	if a.cal.TTLOK {
		e["ttl_s"] = a.cal.TTL
	}
	classe, trecho := "", ""
	if persistiu && len(a.ultimasLimpas) > 0 {
		for _, r := range a.ultimasLimpas {
			if c, t := contexto(r.Corpo, nonce); c != "" {
				classe, trecho = c, t
				break
			}
		}
		if classe != "" {
			e["onde"] = classe
			e["contexto"] = primeiraLinha(trecho, 200)
		}
	}
	emit("unkeyed", e)

	cmds := []string{
		fmt.Sprintf("curl -s -D- -o /dev/null -H '%s: %s' '%s'   # injeta", hdr, nonce, u),
		fmt.Sprintf("curl -s -D- '%s' | grep -F '%s'              # leitura LIMPA, sem o cabeçalho", u, nonce),
	}
	switch {
	case persistiu && (classe == "script-src" || classe == "base-href"):
		a.finding("cache-envenenado-xss", "crit",
			"entrada não-chaveada guardada em contexto executável: "+hdr,
			fmt.Sprintf("o nonce %s, mandado UMA vez em %s, voltou em %d de %d leituras limpas (conexão nova, sem cookie, sem o cabeçalho) "+
				"e caiu em %s. Trecho literal: %s. Quem receber a resposta guardada busca script de terceiro. "+
				"Esta ferramenta NÃO confirma execução de JavaScript — quem prova isso é o xssprobe/navcap sobre a MESMA URL com buster.",
				nonce, hdr, hits, reads, classe, primeiraLinha(trecho, 160)), u, cmds)
	case persistiu:
		a.finding("cache-envenenado", "high", "cache envenenado por entrada não-chaveada: "+hdr,
			fmt.Sprintf("o nonce %s, mandado UMA vez em %s, voltou em %d de %d leituras limpas em %s, %s. "+
				"A foto do antes (a mesma URL com OUTRO buster, lida antes da injeção) veio SEM o nonce. "+
				"O alvo não tinha como produzir essa string: ele a devolveu porque a guardou. "+
				"Intervalo entre a injeção e a leitura: %d ms.",
				nonce, hdr, hits, reads, naoVazio(strings.Join(ipsLidos, ", "), "1 conexão"),
				a.provaEstado(ll), intervalo), u, cmds)
	case difPersistiu:
		a.finding("cache-entrada-nao-chaveada", "med", hdr+" não entra na chave e muda a resposta guardada",
			"a resposta produzida pela sonda foi devolvida a uma leitura limpa, mas o valor injetado não aparece "+
				"literalmente: o conteúdo é inócuo por enquanto. Vale procurar um valor com efeito (link absoluto, esquema, idioma).",
			u, cmds)
	case refl:
		ft := "host-header-refletido"
		if !ehFamiliaHost(hdr) {
			ft = "entrada-refletida"
		}
		a.finding(ft, "info", hdr+" é refletido, mas NÃO persiste",
			"o valor voltou em "+onde+" na resposta à própria sonda, e sumiu nas "+fmt.Sprint(reads)+
				" leituras limpas. ISTO NÃO É ACHADO: reflexão não é envenenamento — o que promove é persistência.",
			u, nil)
	default:
		if a.cal.TTLOK && a.cal.TTL*1000 < intervalo {
			a.aviso(fmt.Sprintf("%s: negativo NÃO conclusivo — a TTL declarada é %ds e a leitura limpa saiu %d ms "+
				"depois da injeção; a entrada pode ter expirado antes de ser lida (suba -c ou baixe -reads)",
				hdr, a.cal.TTL, intervalo))
		} else if a.o.verbose {
			a.prog(fmt.Sprintf("%s: mudou a resposta na fase barata e não persistiu na fase cara (intervalo %d ms)", hdr, intervalo))
		}
	}
}

func (a *app) provaEstado(ll leituraLimpa) string {
	if ll.fonte == "" {
		return "sem estado de cache declarado nessas leituras — o eco pode vir de estado compartilhado na ORIGEM, " +
			"e não da borda; confira com -v e com o Age"
	}
	s := "com " + ll.fonte
	if ll.ageOK {
		s += fmt.Sprintf(" e Age %d", ll.ageMax)
	}
	return s
}

func ehFamiliaHost(h string) bool {
	l := strings.ToLower(h)
	return strings.Contains(l, "host") || l == "forwarded" || strings.Contains(l, "-server")
}

type leituraLimpa struct {
	reads, hits int
	ips         []string
	fonte       string
	ageMax      int
	ageOK       bool
}

func (a *app) lerLimpo(ctx context.Context, u, nonce string) leituraLimpa {
	var out leituraLimpa
	alvos := a.ips
	if a.o.pin != "" {
		alvos = []string{a.o.pin}
	}
	if len(alvos) == 0 {
		alvos = []string{""}
	}
	n := a.o.reads
	if n < 1 {
		n = 1
	}
	c := a.o.c
	if a.leituraImediata {
		c = n
	}
	var mu sync.Mutex
	a.ultimasLimpas = nil
	vistos := map[string]bool{}
	paralelo(ctx, n, c, func(ctx context.Context, i int) {
		ip := alvos[i%len(alvos)]
		r, l, err := a.limpa(ctx, u, ip, "limpa")
		if err != nil {
			a.aviso("leitura limpa falhou: " + err.Error())
			return
		}
		ok, _ := contemNonce(r, nonce)
		mu.Lock()
		out.reads++
		if ip != "" && !vistos[ip] {
			vistos[ip] = true
			out.ips = append(out.ips, ip)
		}
		a.ultimasLimpas = append(a.ultimasLimpas, r)
		if ok {
			out.hits++
			if l.Estado == "hit" && out.fonte == "" {
				out.fonte = l.Fonte
			}
			if l.AgeOK {
				out.ageOK = true
				if l.Age > out.ageMax {
					out.ageMax = l.Age
				}
			}
		}
		mu.Unlock()
		if ok && a.o.verbose {
			a.prog(fmt.Sprintf("leitura limpa %d/%d em %s: nonce PRESENTE (estado=%s)", i+1, n, naoVazio(ip, "ip padrão"), l.Estado))
		}
	})
	return out
}
