package main

import (
	stdhtml "html"
	"regexp"
	"strings"
)

type Tag struct {
	Nome  string
	Fecha bool
	Attr  map[string]string
}

func (t Tag) A(k string) string { return t.Attr[k] }

func espaco(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' }

func nomeChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == ':'
}

func lerTag(doc string, i int) (Tag, int, bool) {
	n := len(doc)
	j := i + 1
	t := Tag{Attr: map[string]string{}}
	if j < n && doc[j] == '/' {
		t.Fecha = true
		j++
	}
	ini := j
	for j < n && nomeChar(doc[j]) {
		j++
	}
	if j == ini {
		return Tag{}, i + 1, false
	}
	t.Nome = strings.ToLower(doc[ini:j])

	for j < n {
		for j < n && espaco(doc[j]) {
			j++
		}
		if j >= n {
			break
		}
		if doc[j] == '>' {
			j++
			break
		}
		if doc[j] == '/' {
			j++
			continue
		}
		ini = j
		for j < n && !espaco(doc[j]) && doc[j] != '=' && doc[j] != '>' {
			j++
		}
		chave := strings.ToLower(doc[ini:j])
		valor := ""
		for j < n && espaco(doc[j]) {
			j++
		}
		if j < n && doc[j] == '=' {
			j++
			for j < n && espaco(doc[j]) {
				j++
			}
			if j < n && (doc[j] == '"' || doc[j] == '\'') {
				q := doc[j]
				j++
				ini = j
				for j < n && doc[j] != q {
					j++
				}
				valor = doc[ini:j]
				if j < n {
					j++
				}
			} else {
				ini = j
				for j < n && !espaco(doc[j]) && doc[j] != '>' {
					j++
				}
				valor = doc[ini:j]
			}
		}
		if chave != "" {
			t.Attr[chave] = stdhtml.UnescapeString(valor)
		}
	}
	return t, j, true
}

func tokenizar(doc string) []Tag {
	var out []Tag
	i, n := 0, len(doc)
	for i < n {
		k := strings.IndexByte(doc[i:], '<')
		if k < 0 {
			break
		}
		i += k
		if strings.HasPrefix(doc[i:], "<!--") {
			f := strings.Index(doc[i+4:], "-->")
			if f < 0 {
				break
			}
			i += 4 + f + 3
			continue
		}
		if strings.HasPrefix(doc[i:], "<!") || strings.HasPrefix(doc[i:], "<?") {
			f := strings.IndexByte(doc[i:], '>')
			if f < 0 {
				break
			}
			i += f + 1
			continue
		}
		t, prox, ok := lerTag(doc, i)
		i = prox
		if !ok {
			continue
		}
		out = append(out, t)
		if !t.Fecha && (t.Nome == "script" || t.Nome == "style") {
			f := indiceFecha(doc, i, t.Nome)
			i = f
		}
	}
	return out
}

func indiceFecha(doc string, i int, nome string) int {
	alvo := "</" + nome
	k := strings.Index(strings.ToLower(doc[i:]), alvo)
	if k < 0 {
		return len(doc)
	}
	f := strings.IndexByte(doc[i+k:], '>')
	if f < 0 {
		return len(doc)
	}
	return i + k + f + 1
}

type Campo struct {
	Nome     string
	Tipo     string
	Valor    string
	Marcado  bool
	Desativo bool
	Somente  bool
}

type Form struct {
	Action string
	Metodo string
	Enc    string
	ID     string
	Campos []Campo

	IdxUsuario int
	IdxSenha   int
	Solto      bool
}

var (
	reSenha    = regexp.MustCompile(`(?i)senha|pass|pwd|passw|credencial|secret|contrase|kennwort`)
	reUsuario  = regexp.MustCompile(`(?i)user|usuario|usu.rio|uname|login|logon|^log$|e-?mail|mail|conta|account|matr.cula|cpf|ident|nome|apelido|nick|handle`)
	reTitulo   = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reEmail    = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	reAuthEP   = regexp.MustCompile(`["'` + "`" + `](/[A-Za-z0-9_\-./]{0,60}(?:login|signin|sign-in|authenticate|auth|session|token)[A-Za-z0-9_\-./]{0,30})["'` + "`" + `]`)
	reScript   = regexp.MustCompile(`(?i)<script[^>]+src\s*=\s*["']?([^"'\s>]+)`)
	reTemSenha = regexp.MustCompile(`(?i)type\s*=\s*["']?password`)
)

func extrairForms(doc string) []Form {
	tags := tokenizar(doc)
	var forms []Form
	var atual *Form
	var soltos []Campo
	var optNome string
	var optValor string
	var optAchou bool

	fechaSelect := func() {
		if optNome == "" {
			return
		}
		c := Campo{Nome: optNome, Tipo: "select", Valor: optValor}
		if atual != nil {
			atual.Campos = append(atual.Campos, c)
		} else if optAchou {
			soltos = append(soltos, c)
		}
		optNome, optValor, optAchou = "", "", false
	}

	for _, t := range tags {
		switch t.Nome {
		case "form":
			if t.Fecha {
				fechaSelect()
				if atual != nil {
					forms = append(forms, *atual)
					atual = nil
				}
				continue
			}
			if atual != nil {
				forms = append(forms, *atual)
			}
			m := strings.ToUpper(strings.TrimSpace(t.A("method")))
			if m != "GET" && m != "POST" {
				m = "GET"
			}
			atual = &Form{
				Action: strings.TrimSpace(t.A("action")),
				Metodo: m,
				Enc:    strings.ToLower(t.A("enctype")),
				ID:     t.A("id"),
			}
		case "input":
			if t.Fecha {
				continue
			}
			_, temD := t.Attr["disabled"]
			_, temR := t.Attr["readonly"]
			_, temC := t.Attr["checked"]
			c := Campo{
				Nome:     t.A("name"),
				Tipo:     strings.ToLower(strings.TrimSpace(t.A("type"))),
				Valor:    t.A("value"),
				Marcado:  temC,
				Desativo: temD,
				Somente:  temR,
			}
			if c.Tipo == "" {
				c.Tipo = "text"
			}
			if c.Nome == "" && c.Tipo != "submit" {
				c.Nome = t.A("id")
			}
			if c.Nome == "" {
				continue
			}
			if atual != nil {
				atual.Campos = append(atual.Campos, c)
			} else {
				soltos = append(soltos, c)
			}
		case "textarea":
			if t.Fecha || t.A("name") == "" {
				continue
			}
			c := Campo{Nome: t.A("name"), Tipo: "textarea"}
			if atual != nil {
				atual.Campos = append(atual.Campos, c)
			} else {
				soltos = append(soltos, c)
			}
		case "select":
			if t.Fecha {
				fechaSelect()
				continue
			}
			fechaSelect()
			optNome = t.A("name")
		case "option":
			if t.Fecha || optNome == "" {
				continue
			}
			_, sel := t.Attr["selected"]
			if sel || !optAchou {
				optValor = t.A("value")
				optAchou = true
			}
		case "button":
			if t.Fecha || atual == nil {
				continue
			}
			tipo := strings.ToLower(t.A("type"))
			if tipo == "" {
				tipo = "submit"
			}
			if tipo == "submit" && t.A("name") != "" {
				atual.Campos = append(atual.Campos, Campo{Nome: t.A("name"), Tipo: "submit", Valor: t.A("value")})
			}
		}
	}
	fechaSelect()
	if atual != nil {
		forms = append(forms, *atual)
	}
	if len(soltos) > 0 {
		forms = append(forms, Form{Metodo: "POST", Campos: soltos, Solto: true})
	}
	for i := range forms {
		classificar(&forms[i])
	}
	return forms
}

func classificar(f *Form) {
	f.IdxUsuario, f.IdxSenha = -1, -1
	for i, c := range f.Campos {
		if c.Desativo {
			continue
		}
		if c.Tipo == "password" {
			f.IdxSenha = i
			break
		}
	}
	if f.IdxSenha < 0 {
		for i, c := range f.Campos {
			if !c.Desativo && textoEditavel(c.Tipo) && reSenha.MatchString(c.Nome) {
				f.IdxSenha = i
				break
			}
		}
	}
	if f.IdxSenha < 0 {
		return
	}
	melhor, melhorNota := -1, 0
	for i, c := range f.Campos {
		if c.Desativo || i == f.IdxSenha || !textoEditavel(c.Tipo) {
			continue
		}
		nota := 1
		if reUsuario.MatchString(c.Nome) {
			nota = 3
		}
		if c.Tipo == "email" {
			nota++
		}
		if i < f.IdxSenha {
			nota++
		}
		if nota > melhorNota {
			melhor, melhorNota = i, nota
		}
	}
	f.IdxUsuario = melhor
}

func textoEditavel(tipo string) bool {
	switch tipo {
	case "text", "email", "tel", "number", "search", "url", "":
		return true
	}
	return false
}

func (f Form) EhLogin() bool { return f.IdxSenha >= 0 }

func (f Form) NomeUsuario() string {
	if f.IdxUsuario < 0 {
		return ""
	}
	return f.Campos[f.IdxUsuario].Nome
}

func (f Form) NomeSenha() string {
	if f.IdxSenha < 0 {
		return ""
	}
	return f.Campos[f.IdxSenha].Nome
}

func (f Form) UsuarioPreSetado() string {
	if f.IdxUsuario < 0 {
		return ""
	}
	return strings.TrimSpace(f.Campos[f.IdxUsuario].Valor)
}

func (f Form) Ocultos() []Campo {
	var out []Campo
	for _, c := range f.Campos {
		if c.Tipo == "hidden" && !c.Desativo {
			out = append(out, c)
		}
	}
	return out
}

func titulo(doc string) string {
	m := reTitulo.FindStringSubmatch(doc)
	if m == nil {
		return ""
	}
	return strings.Join(strings.Fields(stdhtml.UnescapeString(m[1])), " ")
}

func temCampoSenha(doc string) bool { return reTemSenha.MatchString(doc) }

func emailsDe(doc string) []string {
	vistos := map[string]bool{}
	var out []string
	for _, e := range reEmail.FindAllString(doc, -1) {
		e = strings.ToLower(e)
		if strings.HasSuffix(e, ".png") || strings.HasSuffix(e, ".jpg") || vistos[e] {
			continue
		}
		vistos[e] = true
		out = append(out, e)
	}
	return out
}

func endpointsAuth(doc string) []string {
	vistos := map[string]bool{}
	var out []string
	for _, m := range reAuthEP.FindAllStringSubmatch(doc, -1) {
		p := m[1]
		if vistos[p] || strings.HasSuffix(p, ".css") || strings.HasSuffix(p, ".png") ||
			strings.HasSuffix(p, ".svg") || strings.HasSuffix(p, ".ico") {
			continue
		}
		vistos[p] = true
		out = append(out, p)
	}
	return out
}

func scriptsDe(doc string) []string {
	var out []string
	for _, m := range reScript.FindAllStringSubmatch(doc, -1) {
		out = append(out, m[1])
	}
	return out
}
