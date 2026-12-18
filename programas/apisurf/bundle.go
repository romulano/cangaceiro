package main

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

type Acao struct {
	ID      string
	Nome    string
	NomeSrc string
	IDSrc   string
	Rota    string
	Chunk   string
	Local   string
	Prev    []string
	Args    string
	ArgSrc  string
	Denied  string

	AnonStatus int
	AnonClass  string
	AuthStatus int
	AuthClass  string
	Keys       []string
	Testado    bool
	Why        string
	RotaUsada  string
	File       string
	Tentadas   []string
}

func (a *Acao) rotulo() string {
	if a.Nome != "" {
		return a.Nome
	}
	return a.ID[:12] + "…"
}

var (
	reHex40      = regexp.MustCompile(`"([0-9a-f]{40})"`)
	reScriptSrc  = regexp.MustCompile(`(?i)<script[^>]+src\s*=\s*["']([^"']+)["']`)
	reChunkPath  = regexp.MustCompile(`(?:static/chunks|_next/static)[A-Za-z0-9._/@%-]*\.js`)
	reHref       = regexp.MustCompile(`(?i)<a[^>]+href\s*=\s*["'](/[^"'#?]*)["']`)
	reRotaAPI    = regexp.MustCompile(`["'](/(?:api|v\d)/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{0,120})["']`)
	reRotaTmpl   = regexp.MustCompile("`(/[A-Za-z0-9._/${}-]{2,140})`")
	reExportTab  = regexp.MustCompile(`\.d\(\s*[\w$]+\s*,\s*\{`)
	reTurboEsm   = regexp.MustCompile(`(?:__turbopack_esm__|__turbopack_context__\.s|[\w$]+\.s)\(\s*\{`)
	reExportPar  = regexp.MustCompile(`["']?([A-Za-z_$][\w$]*)["']?\s*:\s*(?:function\s*\([^)]*\)\s*\{\s*return\s+([A-Za-z_$][\w$]*)\s*;?\s*\}|\(\s*\)\s*=>\s*([A-Za-z_$][\w$]*))`)
	reAwaitCall  = regexp.MustCompile(`await\s+([A-Za-z_$][\w$]*)\s*\(`)
	reDesestrut  = regexp.MustCompile(`\{([^{}]{1,400})\}\s*=\s*$`)
	reIdentSimpl = regexp.MustCompile(`^[A-Za-z_$][\w$]*$`)
)

type Chunk struct {
	URL   string
	Texto string
	Rota  string
}

func minerarAcoes(ch Chunk) []*Acao {
	s := ch.Texto
	temRuntime := strings.Contains(s, "createServerReference") || strings.Contains(s, "callServer")

	porID := map[string]*Acao{}
	ordem := []string{}
	novo := func(id, idsrc string) *Acao {
		if a, ok := porID[id]; ok {
			return a
		}
		a := &Acao{ID: id, IDSrc: idsrc, NomeSrc: "desconhecido", Rota: ch.Rota, Chunk: ch.URL, ArgSrc: "vazio", Args: "[]"}
		porID[id] = a
		ordem = append(ordem, id)
		return a
	}

	for _, pos := range acharTodos(s, "createServerReference") {
		abre := proximoParen(s, pos+len("createServerReference"))
		if abre < 0 {
			continue
		}
		args, fim := argsDe(s, abre)
		if fim < 0 || len(args) == 0 {
			continue
		}
		id, ok := literalString(args[0])
		if !ok || !ehHex40(id) {
			continue
		}
		a := novo(id, "createServerReference")
		a.IDSrc = "createServerReference"
		if len(args) >= 5 {
			if nome, ok := literalString(args[4]); ok && reIdentSimpl.MatchString(nome) {
				a.Nome, a.NomeSrc = nome, "arg5"
			}
		}
		if v := varAtribuidaAntes(s, pos); v != "" {
			a.Local = v
		}
	}

	if temRuntime {
		for _, loc := range reHex40.FindAllStringIndex(s, -1) {
			id := s[loc[0]+1 : loc[1]-1]
			j := loc[0] - 1
			for j >= 0 && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n') {
				j--
			}
			if j < 0 || s[j] != '(' {
				continue
			}
			a := novo(id, "callServer-chunk")
			if a.IDSrc == "hex40" {
				a.IDSrc = "callServer-chunk"
			}
			if a.Local == "" {
				a.Local = varAntesDeChamada(s, j)
			}
		}
	}

	if temRuntime {
		for _, m := range reHex40.FindAllStringSubmatch(s, -1) {
			novo(m[1], "hex40")
		}
	}

	if len(porID) == 0 {
		return nil
	}

	exp := tabelaExports(s)
	for _, a := range porID {
		if a.NomeSrc == "arg5" || a.Local == "" {
			continue
		}
		if n, ok := exp[a.Local]; ok {
			a.Nome, a.NomeSrc = n, "export"
		}
	}

	lerSitiosDeChamada(s, porID)

	out := make([]*Acao, 0, len(ordem))
	for _, id := range ordem {
		out = append(out, porID[id])
	}
	return out
}

func tabelaExports(s string) map[string]string {
	out := map[string]string{}
	coletar := func(idxAbre int) {
		corpo, fim := blocoChaves(s, idxAbre)
		if fim < 0 {
			return
		}
		for _, m := range reExportPar.FindAllStringSubmatch(corpo, -1) {
			local := m[2]
			if local == "" {
				local = m[3]
			}
			if local == "" || m[1] == "" {
				continue
			}
			if _, ja := out[local]; !ja {
				out[local] = m[1]
			}
		}
	}
	for _, loc := range reExportTab.FindAllStringIndex(s, -1) {
		coletar(loc[1] - 1)
	}
	for _, loc := range reTurboEsm.FindAllStringIndex(s, -1) {
		coletar(loc[1] - 1)
	}
	return out
}

func lerSitiosDeChamada(s string, porID map[string]*Acao) {
	porLocal := map[string]*Acao{}
	for _, a := range porID {
		if a.Local != "" {
			porLocal[a.Local] = a
		}
	}
	if len(porLocal) == 0 {
		return
	}
	for _, loc := range reAwaitCall.FindAllStringSubmatchIndex(s, -1) {
		nome := s[loc[2]:loc[3]]
		a := porLocal[nome]
		if a == nil {
			continue
		}
		abre := loc[1] - 1
		args, fim := argsDe(s, abre)
		if fim >= 0 {
			if len(args) == 0 {
				a.Args, a.ArgSrc = "[]", "chunk"
			} else if v, src := argsParaJSON(args); v != "" {
				a.Args, a.ArgSrc = v, src
			}
		}
		ini := loc[0] - 400
		if ini < 0 {
			ini = 0
		}
		antes := strings.TrimRight(s[ini:loc[0]], " \t")
		if strings.HasSuffix(antes, "=") {
			if m := reDesestrut.FindStringSubmatch(antes); m != nil {
				a.Prev = chavesDesestruturacao(m[1])
			}
		}
	}
}

func chavesDesestruturacao(s string) []string {
	var out []string
	for _, p := range partirTopo(s, ',') {
		p = strings.TrimSpace(p)
		if p == "" || strings.HasPrefix(p, "...") {
			continue
		}
		if i := strings.IndexByte(p, ':'); i >= 0 {
			p = p[:i]
		}
		if i := strings.IndexByte(p, '='); i >= 0 {
			p = p[:i]
		}
		p = strings.Trim(strings.TrimSpace(p), `"'`)
		if reIdentSimpl.MatchString(p) {
			out = append(out, p)
		}
	}
	return out
}

func argsParaJSON(args []string) (string, string) {
	src := "chunk"
	out := make([]any, 0, len(args))
	for _, a := range args {
		v, exato := valorJS(strings.TrimSpace(a))
		if !exato {
			src = "inferido"
		}
		out = append(out, v)
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", ""
	}
	return string(b), src
}

func valorJS(s string) (any, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, false
	}
	switch {
	case s == "true":
		return true, true
	case s == "false":
		return false, true
	case s == "null", s == "void 0", s == "undefined":
		return nil, true
	}
	if v, ok := literalString(s); ok {
		return v, true
	}
	if s[0] == '{' {
		corpo, fim := blocoChaves(s, 0)
		if fim < 0 {
			return map[string]any{}, false
		}
		obj := map[string]any{}
		exato := true
		for _, par := range partirTopo(corpo, ',') {
			par = strings.TrimSpace(par)
			if par == "" {
				continue
			}
			k, v, ok := strings.Cut(par, ":")
			if !ok {
				k = strings.TrimSpace(par)
				v = k
			}
			chave := strings.Trim(strings.TrimSpace(k), `"'`)
			if !reIdentSimpl.MatchString(chave) {
				exato = false
				continue
			}
			val, ex := valorJS(v)
			if !ex {
				exato = false
			}
			obj[chave] = val
		}
		return obj, exato
	}
	if s[0] == '[' {
		return []any{}, false
	}
	var num json.Number
	if err := json.Unmarshal([]byte(s), &num); err == nil {
		var f any
		if err := json.Unmarshal([]byte(s), &f); err == nil {
			return f, true
		}
	}
	return nil, false
}

func minerarRotas(texto string) []string {
	vistos := map[string]bool{}
	var out []string
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" || len(p) > 160 || vistos[p] {
			return
		}
		vistos[p] = true
		out = append(out, p)
	}
	for _, m := range reRotaAPI.FindAllStringSubmatch(texto, -1) {
		add(m[1])
	}
	for _, m := range reRotaTmpl.FindAllStringSubmatch(texto, -1) {
		p := regexp.MustCompile(`\$\{[^}]*\}`).ReplaceAllString(m[1], "{}")
		if strings.HasPrefix(p, "/") && strings.Count(p, "/") >= 2 {
			add(p)
		}
	}
	sort.Strings(out)
	return out
}

func scriptsDe(html, base string) []string {
	vistos := map[string]bool{}
	var out []string
	add := func(u string) {
		if u == "" {
			return
		}
		if strings.HasPrefix(u, "//") {
			u = "https:" + u
		}
		if !strings.HasPrefix(u, "http") {
			u = juntarURL(base, u)
		}
		if vistos[u] {
			return
		}
		vistos[u] = true
		out = append(out, u)
	}
	for _, m := range reScriptSrc.FindAllStringSubmatch(html, -1) {
		add(m[1])
	}
	for _, m := range reChunkPath.FindAllString(html, -1) {
		m = strings.TrimPrefix(m, "_next/")
		if !strings.HasPrefix(m, "/") {
			m = "/_next/" + strings.TrimPrefix(m, "/")
		}
		add(m)
	}
	return out
}

func linksDe(html string) []string {
	vistos := map[string]bool{}
	var out []string
	for _, m := range reHref.FindAllStringSubmatch(html, -1) {
		p := m[1]
		if strings.HasPrefix(p, "//") || strings.Contains(p, ".") || vistos[p] {
			continue
		}
		vistos[p] = true
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func chunksDoManifesto(corpo string) []string {
	var m struct {
		Pages map[string][]string `json:"pages"`
	}
	if err := json.Unmarshal([]byte(corpo), &m); err != nil || len(m.Pages) == 0 {
		return nil
	}
	vistos := map[string]bool{}
	var out []string
	for _, arr := range m.Pages {
		for _, c := range arr {
			c = "/_next/" + strings.TrimPrefix(c, "/")
			if !vistos[c] {
				vistos[c] = true
				out = append(out, c)
			}
		}
	}
	sort.Strings(out)
	return out
}

func acharTodos(s, sub string) []int {
	var out []int
	for i := 0; ; {
		j := strings.Index(s[i:], sub)
		if j < 0 {
			return out
		}
		out = append(out, i+j)
		i += j + len(sub)
	}
}

func proximoParen(s string, i int) int {
	for ; i < len(s); i++ {
		switch s[i] {
		case '(':
			return i
		case ' ', '\t', '\n', '\r':
		default:
			return -1
		}
	}
	return -1
}

func argsDe(s string, abre int) ([]string, int) {
	if abre < 0 || abre >= len(s) || s[abre] != '(' {
		return nil, -1
	}
	prof := 0
	ini := abre + 1
	var args []string
	for i := abre; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"', '\'', '`':
			j := fimString(s, i)
			if j < 0 {
				return nil, -1
			}
			i = j
		case '(', '{', '[':
			prof++
		case ')', '}', ']':
			prof--
			if prof == 0 && c == ')' {
				if t := strings.TrimSpace(s[ini:i]); t != "" || len(args) > 0 {
					args = append(args, t)
				}
				return args, i
			}
		case ',':
			if prof == 1 {
				args = append(args, strings.TrimSpace(s[ini:i]))
				ini = i + 1
			}
		}
	}
	return nil, -1
}

func blocoChaves(s string, abre int) (string, int) {
	if abre < 0 || abre >= len(s) || s[abre] != '{' {
		return "", -1
	}
	prof := 0
	for i := abre; i < len(s); i++ {
		switch s[i] {
		case '"', '\'', '`':
			j := fimString(s, i)
			if j < 0 {
				return "", -1
			}
			i = j
		case '{', '(', '[':
			prof++
		case '}', ')', ']':
			prof--
			if prof == 0 {
				return s[abre+1 : i], i
			}
		}
	}
	return "", -1
}

func fimString(s string, i int) int {
	q := s[i]
	for j := i + 1; j < len(s); j++ {
		if s[j] == '\\' {
			j++
			continue
		}
		if s[j] == q {
			return j
		}
	}
	return -1
}

func partirTopo(s string, sep byte) []string {
	var out []string
	prof, ini := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"', '\'', '`':
			j := fimString(s, i)
			if j < 0 {
				return append(out, s[ini:])
			}
			i = j
		case '{', '(', '[':
			prof++
		case '}', ')', ']':
			prof--
		case sep:
			if prof == 0 {
				out = append(out, s[ini:i])
				ini = i + 1
			}
		}
	}
	return append(out, s[ini:])
}

func literalString(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 2 {
		return "", false
	}
	q := s[0]
	if (q != '"' && q != '\'' && q != '`') || s[len(s)-1] != q {
		return "", false
	}
	corpo := s[1 : len(s)-1]
	if strings.ContainsAny(corpo, "\\") {
		var v string
		if err := json.Unmarshal([]byte(`"`+strings.ReplaceAll(corpo, `"`, `\"`)+`"`), &v); err == nil {
			return v, true
		}
	}
	if strings.Contains(corpo, string(q)) {
		return "", false
	}
	return corpo, true
}

func varAtribuidaAntes(s string, pos int) string {
	i := pos - 1
	for i >= 0 && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n') {
		i--
	}
	if i >= 0 && s[i] == '=' {
		i--
	} else {
		j := strings.LastIndex(s[:pos], "=")
		if j < 0 || pos-j > 40 {
			return ""
		}
		i = j - 1
	}
	fim := i + 1
	for i >= 0 && (isIdent(s[i])) {
		i--
	}
	nome := strings.TrimSpace(s[i+1 : fim])
	if reIdentSimpl.MatchString(nome) {
		return nome
	}
	return ""
}

func varAntesDeChamada(s string, abre int) string {
	lim := abre - 80
	if lim < 0 {
		lim = 0
	}
	seg := s[lim:abre]
	k := strings.LastIndexByte(seg, '=')
	if k < 0 {
		return ""
	}
	if strings.ContainsAny(seg[k+1:], ";{}") {
		return ""
	}
	abs := lim + k
	if abs > 0 && (s[abs-1] == '=' || s[abs-1] == '!' || s[abs-1] == '<' || s[abs-1] == '>') {
		return ""
	}
	if abs+1 < len(s) && (s[abs+1] == '=' || s[abs+1] == '>') {
		return ""
	}
	i := abs - 1
	for i >= 0 && (s[i] == ' ' || s[i] == '\t') {
		i--
	}
	fim := i + 1
	for i >= 0 && isIdent(s[i]) {
		i--
	}
	nome := s[i+1 : fim]
	if reIdentSimpl.MatchString(nome) {
		return nome
	}
	return ""
}

func isIdent(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func ehHex40(s string) bool {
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
