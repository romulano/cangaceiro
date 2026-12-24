package ponte

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"cangaceiro/store"
)

// mascara troca dados sensíveis por marcadores. Trabalha com dois conhecimentos: PADRÕES
// (e-mail, token, CPF, hash…) e VALORES desta missão (endereços do escopo, senhas e cookies
// que passaram pelo tráfego, segredos citados na prova). Os valores são trocados em qualquer
// lugar em que apareçam, então a mesma coisa recebe sempre o mesmo marcador.
//
// Limite: um dado sem padrão e que a missão não registrou como sensível (um nome no meio de
// um texto) passa. Por isso o painel mostra a prévia do que o serviço lê.
type mascara struct {
	alvos    map[string]string // host em minúsculas → ALVO, ALVO-2…
	redes    []netip.Prefix
	dominios *regexp.Regexp
	curtos   *regexp.Regexp    // nomes comuns ("web"), trocados só dentro de URL
	ipv4     []string          // endereços conhecidos, do mais longo para o mais curto
	valores  map[string]string // valor exato → marcador
	troca    *strings.Replacer
}

var (
	// Faixa interna escrita pela metade: "10.42.0.x", "10.43.0-255.1".
	reRede = regexp.MustCompile(`\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}(?:\.[xX*]|-\d{1,3}\.[0-9xX*-]+)`)
	reIPv4 = regexp.MustCompile(`\d{1,3}(?:\.\d{1,3}){3}`)
	// O domínio do e-mail pode ser um IP (usuário criado durante o teste).
	reEmail  = regexp.MustCompile(`(?i)[a-z0-9._+-]+(?:@|%40)(?:(?:[a-z0-9-]+\.)+[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})`)
	reJWT    = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?`)
	reAuth   = regexp.MustCompile(`(?i)\b(bearer|basic)(\s+|%20|\+)([A-Za-z0-9._~+/=-]{8,})`)
	reChaves = regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}|\bsk-[A-Za-z0-9_-]{16,}|\bxox[abpr]-[A-Za-z0-9-]{10,}`)
	rePEM    = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`)
	reCPF    = regexp.MustCompile(`\b\d{3}\.\d{3}\.\d{3}-\d{2}\b`)
	reCrypt  = regexp.MustCompile(`\$(?:2[abxy]|1|5|6|P|H|argon2(?:id|i|d)|y)\$[A-Za-z0-9./$=,+-]{8,}`)
	reHex    = regexp.MustCompile(`(?i)\b[0-9a-f]{32,128}\b`)
	reFlag   = regexp.MustCompile(`(?i)\b(?:flag|ctf|htb|thm|hackingclub)\{[^}\s]{1,120}\}`)

	campoSenha = `(?:senha|password|passwd|passwort|pwd|pass|user_pass|new_password|old_password|confirm_password|cpassword)`
	campoToken = `(?:token|access_token|refresh_token|id_token|api_?key|apikey|client_secret|secret_key|_token|csrf_token|_wpnonce)`
	// chave=valor (formulário, query), "chave":"valor" (JSON) e o campo do multipart.
	reSenhaKV   = regexp.MustCompile(`(?i)(\b` + campoSenha + `=)([^&\s"'<>]+)`)
	reTokenKV   = regexp.MustCompile(`(?i)(\b` + campoToken + `=)([^&\s"'<>]+)`)
	reSenhaJSON = regexp.MustCompile(`(?i)("` + campoSenha + `"\s*:\s*")((?:[^"\\]|\\.)+)(")`)
	reTokenJSON = regexp.MustCompile(`(?i)("` + campoToken + `"\s*:\s*")((?:[^"\\]|\\.)+)(")`)
	reSenhaMP   = regexp.MustCompile(`(?i)(name="` + campoSenha + `"\s*?\r?\n\r?\n)([^\r\n]+)`)
	// Texto livre: "senha `x`", "senha: x", "password is x".
	reSenhaTxt = regexp.MustCompile("(?i)(\\b(?:senha|password)\\b(?:\\s*(?:é|is|:)\\s*|\\s+)[`\"'])([^`\"'\\n]{1,120})([`\"'])")
	reSenhaDP  = regexp.MustCompile("(?i)(\\b(?:senha|password)\\s*:\\s*)([^\\s,;`\"'\\[]{3,120})")
	reCookie   = regexp.MustCompile(`(?i)\b((?:PHPSESSID|JSESSIONID|ASP\.NET_SessionId|connect\.sid|laravel_session|XSRF-TOKEN|sessionid|csrftoken|wordpress_[a-z0-9_]+)=)([^;&\s"'<>]+)`)
	reCookieLn = regexp.MustCompile(`(?im)^((?:set-)?cookie:\s*)([^\r\n]+)`)
	reAuthLn   = regexp.MustCompile(`(?im)^((?:proxy-)?authorization:\s*)([^\r\n]+)`)
	// Segredo lido do alvo, em JSON ("secret":"…") ou citado na prova (secret.message = "…").
	reSegredoJSON = regexp.MustCompile(`(?i)"(?:secret|segredo|flag)"\s*:\s*"((?:[^"\\]|\\.){4,})"`)
	reSegredoTxt  = regexp.MustCompile("(?i)\\b(?:secret|segredo|flag)[\\w.]*\\s*[=:]\\s*[`\"']([^`\"'\\n]{4,})[`\"']")
)

func novaMascara(t store.Task, achados []store.Finding, caps []store.Capability, tr []store.Traffic) *mascara {
	m := &mascara{alvos: map[string]string{}, valores: map[string]string{}}

	// 1) Endereços: escopo primeiro (o primeiro item é o ALVO), depois os vistos no tráfego
	// autorizado e nos achados.
	var raizes, curtos []string
	host := func(h string) {
		h = strings.ToLower(strings.Trim(strings.TrimSpace(h), "[]."))
		if h == "" || h == "localhost" {
			return
		}
		ip, err := netip.ParseAddr(h)
		if err != nil {
			if strings.ContainsAny(h, ".-_0123456789") {
				raizes = append(raizes, h)
			} else {
				curtos = append(curtos, h) // "web", "db": trocar em todo lugar estragaria o texto
			}
		} else if ip.IsLoopback() && len(m.alvos) > 0 {
			return
		}
		if r := m.rotulo(h); ip.Is6() {
			m.valores[h] = r // não há padrão para IPv6 no texto: troca pelo valor exato
		}
	}
	for _, e := range t.Scope {
		e = strings.TrimSpace(e)
		if p, err := netip.ParsePrefix(e); err == nil {
			m.redes = append(m.redes, p)
			continue
		}
		host(hostDe(strings.TrimPrefix(e, "*.")))
	}
	for _, x := range tr {
		if !x.OffScope {
			host(hostDe(x.Host))
		}
	}
	for _, a := range achados {
		if strings.Contains(a.Target, "://") {
			host(hostDe(a.Target))
		}
	}
	m.dominios = reDominios(raizes)
	if len(curtos) > 0 {
		for i, c := range curtos {
			curtos[i] = regexp.QuoteMeta(c)
		}
		m.curtos = regexp.MustCompile(`(?i)(://)(` + strings.Join(curtos, "|") + `)([^a-z0-9._-]|$)`)
	}
	for h := range m.alvos {
		if ip, err := netip.ParseAddr(h); err == nil && ip.Is4() {
			m.ipv4 = append(m.ipv4, h)
		}
	}
	sort.Slice(m.ipv4, func(i, j int) bool {
		if len(m.ipv4[i]) != len(m.ipv4[j]) {
			return len(m.ipv4[i]) > len(m.ipv4[j])
		}
		return m.ipv4[i] < m.ipv4[j]
	})

	// 2) Valores: cookies e credenciais que passaram pela missão. Só os longos e com cara de
	// segredo são trocados no texto inteiro; os curtos ("password") ficam por conta dos padrões
	// de campo, senão a palavra sumiria do relatório todo.
	forte := func(v, marca string) {
		v = strings.TrimSpace(v)
		if len(v) >= 8 && strings.ContainsAny(v, "0123456789") && strings.ContainsFunc(v, letra) && m.valores[v] == "" {
			m.valores[v] = marca
			if e := url.QueryEscape(v); e != v {
				m.valores[e] = marca
			}
		}
	}
	varre := func(s string) {
		for _, re := range []*regexp.Regexp{reSenhaKV, reSenhaJSON, reSenhaMP, reSenhaTxt, reSenhaDP} {
			for _, g := range re.FindAllStringSubmatch(s, -1) {
				v := g[2]
				if u, err := url.QueryUnescape(v); err == nil {
					v = u
				}
				// Um payload no campo da senha não é uma senha: ensiná-lo é o propósito.
				if !strings.ContainsAny(v, "'\"<>(){} ") {
					forte(v, "[SENHA]")
				}
			}
		}
	}
	varre(t.Goal)
	varre(t.Description)
	for _, x := range tr {
		varre(x.ReqBody)
		varre(x.URL)
		for k, v := range x.ReqHeaders {
			switch {
			case strings.EqualFold(k, "Cookie"):
				for _, c := range strings.Split(v, ";") {
					if _, val, ok := strings.Cut(c, "="); ok && len(val) >= 16 {
						forte(val, "[COOKIE]")
					}
				}
			case strings.EqualFold(k, "Authorization"):
				if _, val, ok := strings.Cut(v, " "); ok {
					forte(val, "[TOKEN]")
				}
			}
		}
		if v := cabecalho(x.RespHeaders, "Set-Cookie"); v != "" {
			if _, val, ok := strings.Cut(strings.SplitN(v, ";", 2)[0], "="); ok && len(val) >= 16 {
				forte(val, "[COOKIE]")
			}
		}
	}

	// 3) Segredos lidos do alvo: o que a prova mostra vale mais que qualquer outra marca.
	segredos := map[string]bool{}
	segredo := func(v string) {
		if v = strings.TrimSpace(v); len(v) < 4 || segredos[v] || strings.HasPrefix(v, "[") || strings.HasPrefix(v, "<") {
			return
		}
		segredos[v] = true
		m.valores[v] = fmt.Sprintf("[SEGREDO-%d]", len(segredos))
	}
	prova := func(s string) {
		for _, v := range reFlag.FindAllString(s, -1) {
			segredo(v)
		}
		for _, v := range reHex.FindAllString(s, -1) {
			segredo(v)
		}
		for _, re := range []*regexp.Regexp{reSegredoJSON, reSegredoTxt} {
			for _, g := range re.FindAllStringSubmatch(s, -1) {
				segredo(g[1])
			}
		}
	}
	for _, a := range achados {
		prova(a.Title + "\n" + a.Detail + "\n" + a.Evidence)
	}
	for _, c := range caps {
		prova(c.Summary + "\n" + c.PoC)
	}

	// Do mais longo para o mais curto: um valor contido em outro não estraga o maior.
	vs := make([]string, 0, len(m.valores))
	for v := range m.valores {
		vs = append(vs, v)
	}
	sort.Slice(vs, func(i, j int) bool {
		if len(vs[i]) != len(vs[j]) {
			return len(vs[i]) > len(vs[j])
		}
		return vs[i] < vs[j]
	})
	var pares []string
	for _, v := range vs {
		pares = append(pares, v, m.valores[v])
	}
	m.troca = strings.NewReplacer(pares...)
	return m
}

func letra(r rune) bool { return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') }

// rotulo devolve o marcador do host, criando um na primeira vez.
func (m *mascara) rotulo(h string) string {
	if r := m.alvos[h]; r != "" {
		return r
	}
	r := "ALVO"
	if n := len(m.alvos); n > 0 {
		r = fmt.Sprintf("ALVO-%d", n+1)
	}
	m.alvos[h] = r
	return r
}

// hostDe tira esquema, caminho e porta.
func hostDe(s string) string {
	s = strings.TrimSpace(s)
	if _, r, ok := strings.Cut(s, "://"); ok {
		s = r
	}
	s, _, _ = strings.Cut(s, "/")
	s, _, _ = strings.Cut(s, "?")
	if strings.Count(s, ":") == 1 {
		s, _, _ = strings.Cut(s, ":")
	} else if strings.HasPrefix(s, "[") {
		s, _, _ = strings.Cut(s[1:], "]")
	}
	return s
}

// reDominios casa cada domínio da missão e qualquer subdomínio dele.
func reDominios(raizes []string) *regexp.Regexp {
	if len(raizes) == 0 {
		return nil
	}
	sort.Slice(raizes, func(i, j int) bool { return len(raizes[i]) > len(raizes[j]) })
	var q []string
	for _, r := range raizes {
		q = append(q, regexp.QuoteMeta(r))
	}
	return regexp.MustCompile(`(?i)(?:[a-z0-9_-]+\.)*(?:` + strings.Join(q, "|") + `)`)
}

// ip devolve o marcador de um IPv4 e quantos dígitos à esquerda não fazem parte dele
// ("%2010.0.0.5" casa como "010.0.0.5"). Endereço interno também conta: revela a rede do alvo.
func (m *mascara) ip(s string) (marca string, sobra int) {
	for i := 0; i < 3 && i < len(s) && s[i] != '.'; i++ {
		ip, err := netip.ParseAddr(s[i:])
		if err != nil {
			continue
		}
		if r := m.alvos[ip.String()]; r != "" {
			return r, i
		}
		dentro := ip.IsPrivate()
		for _, p := range m.redes {
			dentro = dentro || p.Contains(ip)
		}
		if dentro {
			return m.rotulo(ip.String()), i
		}
	}
	return "", 0
}

func (m *mascara) texto(s string) string {
	if s == "" {
		return s
	}
	s = m.troca.Replace(s)
	s = rePEM.ReplaceAllString(s, "[CHAVE-PRIVADA]")
	s = reAuthLn.ReplaceAllString(s, "${1}[TOKEN]")
	s = reCookieLn.ReplaceAllString(s, "${1}[COOKIE]")
	s = reJWT.ReplaceAllString(s, "[TOKEN]")
	s = reAuth.ReplaceAllString(s, "${1}${2}[TOKEN]")
	s = reChaves.ReplaceAllString(s, "[TOKEN]")
	s = reSenhaMP.ReplaceAllString(s, "${1}[SENHA]")
	s = reSenhaJSON.ReplaceAllString(s, "${1}[SENHA]${3}")
	s = reTokenJSON.ReplaceAllString(s, "${1}[TOKEN]${3}")
	s = reSenhaKV.ReplaceAllString(s, "${1}[SENHA]")
	s = reTokenKV.ReplaceAllString(s, "${1}[TOKEN]")
	s = reSenhaTxt.ReplaceAllString(s, "${1}[SENHA]${3}")
	s = reSenhaDP.ReplaceAllString(s, "${1}[SENHA]")
	s = reCookie.ReplaceAllString(s, "${1}[COOKIE]")
	s = reEmail.ReplaceAllString(s, "[EMAIL]")
	s = reCPF.ReplaceAllString(s, "[CPF]")
	s = reCrypt.ReplaceAllString(s, "[HASH]")
	s = reFlag.ReplaceAllString(s, "[SEGREDO]")
	s = reHex.ReplaceAllString(s, "[HASH]")
	if m.dominios != nil {
		s = m.dominios.ReplaceAllStringFunc(s, func(h string) string { return m.rotulo(strings.ToLower(h)) })
	}
	if m.curtos != nil {
		s = m.curtos.ReplaceAllStringFunc(s, func(x string) string {
			g := m.curtos.FindStringSubmatch(x)
			return g[1] + m.rotulo(strings.ToLower(g[2])) + g[3]
		})
	}
	s = reRede.ReplaceAllString(s, "[REDE-INTERNA]")
	s = reIPv4.ReplaceAllStringFunc(s, func(x string) string {
		if r, i := m.ip(x); r != "" {
			return x[:i] + r
		}
		return x
	})
	// O que sobrou está colado em outros dígitos ("10.0.0.28000").
	for _, h := range m.ipv4 {
		s = strings.ReplaceAll(s, h, m.alvos[h])
	}
	return s
}

// aplicar mascara todo texto de v (ponteiro), menos os campos `ponte:"livre"`.
func (m *mascara) aplicar(v any) { m.anda(reflect.ValueOf(v).Elem()) }

func (m *mascara) anda(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		v.SetString(m.texto(v.String()))
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).Tag.Get("ponte") != "livre" {
				m.anda(v.Field(i))
			}
		}
	case reflect.Slice:
		for i := 0; i < v.Len(); i++ {
			m.anda(v.Index(i))
		}
	}
}

// vazou é a conferência final, independente da troca: procura os valores conhecidos no
// texto como está e também decodificado (%2E, \u002e).
func (m *mascara) vazou(s string) bool {
	formas := []string{s}
	if u, err := url.PathUnescape(s); err == nil && u != s {
		formas = append(formas, u)
	}
	for _, f := range formas {
		for v := range m.valores {
			if strings.Contains(f, v) {
				return true
			}
		}
		if m.dominios != nil && m.dominios.MatchString(f) || m.curtos != nil && m.curtos.MatchString(f) {
			return true
		}
		for _, h := range m.ipv4 {
			if strings.Contains(f, h) {
				return true
			}
		}
		for _, x := range reIPv4.FindAllString(f, -1) {
			if r, _ := m.ip(x); r != "" {
				return true
			}
		}
	}
	return false
}

func (m *mascara) vazouEm(v any) bool {
	b, err := json.Marshal(v)
	if err != nil {
		return true
	}
	var x any
	if json.Unmarshal(b, &x) != nil {
		return true
	}
	return m.vazouNo(x)
}

func (m *mascara) vazouNo(x any) bool {
	switch t := x.(type) {
	case string:
		return m.vazou(t)
	case []any:
		for _, y := range t {
			if m.vazouNo(y) {
				return true
			}
		}
	case map[string]any:
		for _, y := range t {
			if m.vazouNo(y) {
				return true
			}
		}
	}
	return false
}
