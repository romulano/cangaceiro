package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type Ident struct {
	Valor  string
	Tipo   string
	JPath  string
	Origem string
	Dono   string
}

var (
	reUUID     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`)
	reULID     = regexp.MustCompile(`^[0-7][0-9ABCDEFGHJKMNPQRSTVWXYZ]{25}$`)
	reObjectID = regexp.MustCompile(`^[0-9a-f]{24}$`)
	reSlug     = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+){1,6}$`)
	reChaveID  = regexp.MustCompile(`(?i)(^|_)(id|uuid|guid|key|ref)$|(^|_)id[_-]?\w*$|\wId$`)
	reChaveSlg = regexp.MustCompile(`(?i)^(slug|handle|code|codigo|permalink|username)$`)
)

func classificar(chave string, v any) (valor, tipo string, ok bool) {
	switch t := v.(type) {
	case string:
		s := t
		switch {
		case reUUID.MatchString(s):
			return s, "uuid", true
		case reULID.MatchString(s):
			return s, "ulid", true
		case reObjectID.MatchString(s):
			return s, "objectid", true
		case reChaveSlg.MatchString(chave) && reSlug.MatchString(s):
			return s, "slug", true
		case reChaveID.MatchString(chave) && s != "" && len(s) <= 64 && !strings.ContainsAny(s, " \t\n"):
			if _, err := strconv.Atoi(s); err == nil {
				return s, "int", true
			}
			if reSlug.MatchString(s) {
				return s, "slug", true
			}
		}
	case json.Number:
		if reChaveID.MatchString(chave) {
			if _, err := t.Int64(); err == nil {
				return t.String(), "int", true
			}
		}
	case float64:
		if reChaveID.MatchString(chave) && t == float64(int64(t)) && t >= 0 {
			return strconv.FormatInt(int64(t), 10), "int", true
		}
	}
	return "", "", false
}

func minerarIdents(corpo, origem string) []Ident {
	dec := json.NewDecoder(strings.NewReader(corpo))
	dec.UseNumber()
	var raiz any
	if err := dec.Decode(&raiz); err != nil {
		return nil
	}
	vistos := map[string]bool{}
	var out []Ident
	var anda func(v any, caminho, chave string, prof int)
	anda = func(v any, caminho, chave string, prof int) {
		if prof > 12 {
			return
		}
		switch t := v.(type) {
		case map[string]any:
			chaves := make([]string, 0, len(t))
			for k := range t {
				chaves = append(chaves, k)
			}
			sort.Strings(chaves)
			for _, k := range chaves {
				sub := k
				if caminho != "" {
					sub = caminho + "." + k
				}
				anda(t[k], sub, k, prof+1)
			}
		case []any:
			for _, it := range t {
				anda(it, caminho+"[]", chave, prof+1)
			}
		default:
			val, tipo, ok := classificar(chave, v)
			if !ok {
				return
			}
			ch := tipo + "|" + val + "|" + caminho
			if vistos[ch] {
				return
			}
			vistos[ch] = true
			out = append(out, Ident{Valor: val, Tipo: tipo, JPath: caminho, Origem: origem, Dono: "desconhecido"})
		}
	}
	anda(raiz, "", "", 0)
	return out
}

type harDoc struct {
	Log struct {
		Entries []struct {
			Request struct {
				Method   string `json:"method"`
				URL      string `json:"url"`
				Headers  []struct{ Name, Value string }
				PostData struct {
					MimeType string `json:"mimeType"`
					Text     string `json:"text"`
				} `json:"postData"`
			} `json:"request"`
			Response struct {
				Status  int `json:"status"`
				Content struct {
					MimeType string `json:"mimeType"`
					Text     string `json:"text"`
					Encoding string `json:"encoding"`
				} `json:"content"`
			} `json:"response"`
			ResourceType string `json:"_resourceType"`
		} `json:"entries"`
	} `json:"log"`
}

func lerHAR(b []byte, origem string) ([]*Endpoint, []Ident, error) {
	var d harDoc
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, nil, fmt.Errorf("%s: não é um HAR 1.2 legível: %w", origem, err)
	}
	if len(d.Log.Entries) == 0 {
		return nil, nil, fmt.Errorf("%s: HAR sem log.entries", origem)
	}
	var eps []*Endpoint
	var ids []Ident
	for _, e := range d.Log.Entries {
		cam, q := partirURL(e.Request.URL)
		ep := &Endpoint{
			Method: strings.ToUpper(naoVazio(e.Request.Method, "GET")),
			Path:   cam, Query: q, Source: "har",
			Body: e.Request.PostData.Text, CType: e.Request.PostData.MimeType,
		}
		for _, h := range e.Request.Headers {
			if !cabProibido(h.Name) && !strings.HasPrefix(h.Name, ":") {
				ep.Headers = append(ep.Headers, hdrKV{h.Name, h.Value})
			}
		}
		eps = append(eps, ep)
		if txt := e.Response.Content.Text; txt != "" && e.Response.Content.Encoding != "base64" {
			ids = append(ids, minerarIdents(txt, e.Request.URL)...)
		}
	}
	return eps, ids, nil
}

type navReq struct {
	URL      string `json:"url"`
	Method   string `json:"method"`
	Type     string `json:"type"`
	Status   int    `json:"status"`
	MimeType string `json:"mimeType"`
}

func lerNavcap(dir string) ([]*Endpoint, []Ident, []Chunk, error) {
	cands := []string{dir}
	if _, err := os.Stat(filepath.Join(dir, "rede.json")); err != nil {
		ents, err2 := os.ReadDir(dir)
		if err2 != nil {
			return nil, nil, nil, fmt.Errorf("%s: %w", dir, err2)
		}
		cands = nil
		for _, e := range ents {
			if e.IsDir() {
				cands = append(cands, filepath.Join(dir, e.Name()))
			}
		}
	}
	var eps []*Endpoint
	var ids []Ident
	var chunks []Chunk
	achou := false
	for _, d := range cands {
		b, err := os.ReadFile(filepath.Join(d, "rede.json"))
		if err != nil {
			continue
		}
		achou = true
		var reqs []navReq
		if err := json.Unmarshal(b, &reqs); err != nil {
			return nil, nil, nil, fmt.Errorf("%s/rede.json: %w", d, err)
		}
		porBase := map[string]string{}
		corpos, _ := os.ReadDir(filepath.Join(d, "corpos"))
		for _, c := range corpos {
			if c.IsDir() {
				continue
			}
			cb, err := os.ReadFile(filepath.Join(d, "corpos", c.Name()))
			if err != nil {
				continue
			}
			nome := c.Name()
			if i := strings.Index(nome, "-"); i > 0 && i <= 3 {
				nome = nome[i+1:]
			}
			porBase[nome] = string(cb)
		}
		for _, r := range reqs {
			cam, q := partirURL(r.URL)
			ep := &Endpoint{Method: strings.ToUpper(naoVazio(r.Method, "GET")), Path: cam, Query: q, Source: "navcap"}
			eps = append(eps, ep)
			base := filepath.Base(cam)
			corpo, ok := porBase[base]
			if !ok {
				corpo, ok = porBase[naoNome.ReplaceAllString(base, "_")]
			}
			if !ok {
				continue
			}
			if strings.Contains(r.MimeType, "javascript") || strings.HasSuffix(cam, ".js") {
				chunks = append(chunks, Chunk{URL: r.URL, Texto: corpo, Rota: "(navcap)"})
				continue
			}
			ids = append(ids, minerarIdents(corpo, r.URL)...)
		}
	}
	if !achou {
		return nil, nil, nil, fmt.Errorf("%s: nenhum rede.json encontrado (o -nav espera o diretório do navcap)", dir)
	}
	return eps, ids, chunks, nil
}

var naoNome = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

type tabelaIdent struct {
	todos []Ident
}

func novaTabela(ids []Ident) *tabelaIdent { return &tabelaIdent{todos: ids} }

func (t *tabelaIdent) paraParametro(caminho, param string) (Ident, bool) {
	subst := substantivoAntes(caminho, param)
	alvo := singular(strings.ToLower(subst))
	pnome := singular(strings.ToLower(strings.Trim(param, "{}")))

	melhor := Ident{}
	melhorNota := 0
	for _, id := range t.todos {
		jp := strings.ToLower(id.JPath)
		orig := strings.ToLower(id.Origem)
		nota := 0
		if alvo != "" && (strings.Contains(jp, alvo) || strings.Contains(orig, alvo)) {
			nota += 4
		}
		if pnome != "" && pnome != "id" && strings.Contains(jp, pnome) {
			nota += 3
		}
		if strings.HasSuffix(jp, ".id") || jp == "id" {
			nota++
		}
		if nota > melhorNota {
			melhorNota, melhor = nota, id
		}
	}
	if melhorNota < 4 {
		return Ident{}, false
	}
	return melhor, true
}

func substantivoAntes(caminho, param string) string {
	segs := strings.Split(strings.Trim(caminho, "/"), "/")
	for i, s := range segs {
		if s == "{"+param+"}" && i > 0 {
			return segs[i-1]
		}
	}
	return ""
}

func singular(s string) string {
	switch {
	case strings.HasSuffix(s, "ies") && len(s) > 4:
		return s[:len(s)-3] + "y"
	case strings.HasSuffix(s, "ses") && len(s) > 4:
		return s[:len(s)-2]
	case strings.HasSuffix(s, "s") && len(s) > 3:
		return s[:len(s)-1]
	}
	return s
}
