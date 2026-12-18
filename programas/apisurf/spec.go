package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

type hdrKV struct{ K, V string }

type Endpoint struct {
	Method    string
	Path      string
	Query     string
	Source    string
	Params    []string
	Falta     []string
	Body      string
	CType     string
	Headers   []hdrKV
	RespProps []string
	Prefixo   string

	URL     string
	Status  int
	Len     int
	Title   string
	Sim     string
	MS      int
	Testado bool
	Why     string
	File    string
	Usados  map[string]string
}

type specDoc struct {
	raw     map[string]any
	tipo    string
	versao  string
	basePfx string
}

var reYAMLish = regexp.MustCompile(`(?m)^\s*(openapi|swagger|info|paths)\s*:\s*`)

func carregarSpec(b []byte, origem string) (*specDoc, error) {
	t := strings.TrimSpace(string(b))
	if t == "" {
		return nil, errors.New(origem + ": documento vazio")
	}
	if t[0] != '{' && t[0] != '[' {
		if reYAMLish.MatchString(t) {
			return nil, errors.New(origem + ": isto é YAML, não JSON. apisurf não lê YAML — " +
				"não há parser na biblioteca padrão e heurística de YAML produz spec meio lida. " +
				"Converta com um passo seu (`python3 -c 'import sys,yaml,json;json.dump(yaml.safe_load(sys.stdin),sys.stdout)' < spec.yaml > spec.json`) e passe o JSON")
		}
		return nil, errors.New(origem + ": não é um documento JSON (começa com " + primeiros(t, 12) + ")")
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, errors.New(origem + ": JSON inválido: " + err.Error())
	}
	d := &specDoc{raw: m}
	switch {
	case str(m["openapi"]) != "":
		d.tipo, d.versao = "openapi3", str(m["openapi"])
	case str(m["swagger"]) != "":
		d.tipo, d.versao = "swagger2", str(m["swagger"])
	case m["item"] != nil && m["info"] != nil:
		d.tipo, d.versao = "postman21", postmanVersao(m)
	default:
		return nil, errors.New(origem + ": JSON sem `openapi`, `swagger` nem `item`/`info` — não é OpenAPI 3.x, Swagger 2.0 nem Postman v2.1")
	}
	if d.tipo == "swagger2" {
		d.basePfx = strings.TrimRight(str(m["basePath"]), "/")
	}
	return d, nil
}

func postmanVersao(m map[string]any) string {
	if info, ok := m["info"].(map[string]any); ok {
		s := str(info["schema"])
		if strings.Contains(s, "v2.1") {
			return "2.1.0"
		}
		if s != "" {
			return s
		}
	}
	return "2.1.0"
}

func (d *specDoc) Endpoints() []*Endpoint {
	switch d.tipo {
	case "postman21":
		return d.postman()
	default:
		return d.openapi()
	}
}

var metodosHTTP = []string{"get", "post", "put", "patch", "delete", "head", "options"}

func (d *specDoc) openapi() []*Endpoint {
	paths, _ := d.raw["paths"].(map[string]any)
	if paths == nil {
		return nil
	}
	chaves := make([]string, 0, len(paths))
	for k := range paths {
		chaves = append(chaves, k)
	}
	sort.Strings(chaves)

	var out []*Endpoint
	for _, p := range chaves {
		item, _ := paths[p].(map[string]any)
		if item == nil {
			continue
		}
		comuns := paramsDe(item["parameters"])
		for _, mt := range metodosHTTP {
			op, _ := item[mt].(map[string]any)
			if op == nil {
				continue
			}
			e := &Endpoint{
				Method: strings.ToUpper(mt),
				Path:   d.basePfx + p,
				Source: "spec",
				Params: paramsCaminho(p),
			}
			_ = append(comuns, paramsDe(op["parameters"])...)
			body, ctype := d.corpoDe(op)
			e.Body, e.CType = body, ctype
			e.RespProps = d.propsResposta(op)
			out = append(out, e)
		}
	}
	return out
}

var reChave = regexp.MustCompile(`\{([^{}/]+)\}`)

func paramsCaminho(p string) []string {
	var out []string
	for _, m := range reChave.FindAllStringSubmatch(p, -1) {
		out = append(out, m[1])
	}
	return out
}

func paramsDe(v any) []string {
	arr, _ := v.([]any)
	var out []string
	for _, it := range arr {
		m, _ := it.(map[string]any)
		if m != nil && str(m["in"]) == "path" {
			out = append(out, str(m["name"]))
		}
	}
	return out
}

func (d *specDoc) corpoDe(op map[string]any) (string, string) {
	if rb, ok := op["requestBody"].(map[string]any); ok {
		rb = d.deref(rb, map[string]bool{})
		if ct, ok := rb["content"].(map[string]any); ok {
			for _, mime := range []string{"application/json", "application/*+json", "text/json"} {
				if mv, ok := ct[mime].(map[string]any); ok {
					if sch, ok := mv["schema"].(map[string]any); ok {
						if v, ok := d.minimo(sch, map[string]bool{}, 0); ok {
							return marshal(v), "application/json"
						}
					}
				}
			}
		}
		return "", ""
	}
	arr, _ := op["parameters"].([]any)
	for _, it := range arr {
		m, _ := it.(map[string]any)
		if m == nil || str(m["in"]) != "body" {
			continue
		}
		if sch, ok := m["schema"].(map[string]any); ok {
			if v, ok := d.minimo(sch, map[string]bool{}, 0); ok {
				return marshal(v), "application/json"
			}
		}
	}
	return "", ""
}

func (d *specDoc) propsResposta(op map[string]any) []string {
	resp, _ := op["responses"].(map[string]any)
	if resp == nil {
		return nil
	}
	var sch map[string]any
	for _, cod := range []string{"200", "201", "default"} {
		r, _ := resp[cod].(map[string]any)
		if r == nil {
			continue
		}
		r = d.deref(r, map[string]bool{})
		if s, ok := r["schema"].(map[string]any); ok {
			sch = s
			break
		}
		if ct, ok := r["content"].(map[string]any); ok {
			for _, mime := range []string{"application/json", "application/*+json", "text/json"} {
				if mv, ok := ct[mime].(map[string]any); ok {
					if s, ok := mv["schema"].(map[string]any); ok {
						sch = s
					}
				}
			}
		}
		if sch != nil {
			break
		}
	}
	if sch == nil {
		return nil
	}
	sch = d.deref(sch, map[string]bool{})
	if str(sch["type"]) == "array" {
		if it, ok := sch["items"].(map[string]any); ok {
			sch = d.deref(it, map[string]bool{})
		}
	}
	if req := strList(sch["required"]); len(req) > 0 {
		sort.Strings(req)
		return req
	}
	props, _ := sch["properties"].(map[string]any)
	var out []string
	for k := range props {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var reRefLocal = regexp.MustCompile(`^#/(.+)$`)

func (d *specDoc) deref(m map[string]any, visto map[string]bool) map[string]any {
	for i := 0; i < 32; i++ {
		ref := str(m["$ref"])
		if ref == "" {
			return m
		}
		if visto[ref] {
			return map[string]any{"x-apisurf-ciclo": ref}
		}
		visto[ref] = true
		alvo := d.resolver(ref)
		if alvo == nil {
			return map[string]any{"x-apisurf-ref-quebrada": ref}
		}
		m = alvo
	}
	return m
}

func (d *specDoc) resolver(ref string) map[string]any {
	mm := reRefLocal.FindStringSubmatch(ref)
	if mm == nil {
		return nil
	}
	cur := any(d.raw)
	for _, seg := range strings.Split(mm[1], "/") {
		seg = strings.ReplaceAll(strings.ReplaceAll(seg, "~1", "/"), "~0", "~")
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur, ok = m[seg]
		if !ok {
			return nil
		}
	}
	out, _ := cur.(map[string]any)
	return out
}

const profundidadeMax = 8

func (d *specDoc) minimo(sch map[string]any, visto map[string]bool, prof int) (any, bool) {
	if sch == nil || prof > profundidadeMax {
		return nil, false
	}
	if ref := str(sch["$ref"]); ref != "" {
		if visto[ref] {
			return nil, false
		}
		v2 := map[string]bool{}
		for k := range visto {
			v2[k] = true
		}
		v2[ref] = true
		alvo := d.resolver(ref)
		if alvo == nil {
			return nil, false
		}
		return d.minimo(alvo, v2, prof+1)
	}
	if v, ok := sch["example"]; ok {
		return v, true
	}
	if v, ok := sch["default"]; ok {
		return v, true
	}
	if en, ok := sch["enum"].([]any); ok && len(en) > 0 {
		return en[0], true
	}
	for _, comb := range []string{"allOf", "oneOf", "anyOf"} {
		if arr, ok := sch[comb].([]any); ok && len(arr) > 0 {
			if comb == "allOf" {
				merged := map[string]any{}
				for _, it := range arr {
					m, _ := it.(map[string]any)
					if m == nil {
						continue
					}
					if v, ok := d.minimo(m, visto, prof+1); ok {
						if mm, ok := v.(map[string]any); ok {
							for k, vv := range mm {
								merged[k] = vv
							}
						}
					}
				}
				return merged, true
			}
			m, _ := arr[0].(map[string]any)
			return d.minimo(m, visto, prof+1)
		}
	}

	tipo := str(sch["type"])
	if tipo == "" {
		if sch["properties"] != nil {
			tipo = "object"
		} else if sch["items"] != nil {
			tipo = "array"
		}
	}
	switch tipo {
	case "object":
		props, _ := sch["properties"].(map[string]any)
		req := strList(sch["required"])
		out := map[string]any{}
		for _, nome := range req {
			p, _ := props[nome].(map[string]any)
			if p == nil {
				out[nome] = "apisurf"
				continue
			}
			if v, ok := d.minimo(p, visto, prof+1); ok {
				out[nome] = v
			}
		}
		return out, true
	case "array":
		it, _ := sch["items"].(map[string]any)
		if it == nil {
			return []any{}, true
		}
		if v, ok := d.minimo(it, visto, prof+1); ok {
			return []any{v}, true
		}
		return []any{}, true
	case "integer":
		return 1, true
	case "number":
		return 1, true
	case "boolean":
		return false, true
	case "null":
		return nil, true
	default:
		switch str(sch["format"]) {
		case "date-time":
			return "2026-01-01T00:00:00Z", true
		case "date":
			return "2026-01-01", true
		case "uuid":
			return "00000000-0000-4000-8000-000000000000", true
		case "email":
			return "apisurf@example.invalid", true
		case "uri", "url":
			return "https://example.invalid/", true
		case "byte":
			return "YXBpc3VyZg==", true
		}
		return "apisurf", true
	}
}

var rePostmanVar = regexp.MustCompile(`\{\{([^{}]+)\}\}`)

func (d *specDoc) postman() []*Endpoint {
	vars := map[string]string{}
	if arr, ok := d.raw["variable"].([]any); ok {
		for _, it := range arr {
			m, _ := it.(map[string]any)
			if m != nil {
				vars[str(m["key"])] = str(m["value"])
			}
		}
	}
	var out []*Endpoint
	var anda func(items []any, prof int)
	anda = func(items []any, prof int) {
		if prof > 8 {
			return
		}
		for _, it := range items {
			m, _ := it.(map[string]any)
			if m == nil {
				continue
			}
			if sub, ok := m["item"].([]any); ok {
				anda(sub, prof+1)
				continue
			}
			req, _ := m["request"].(map[string]any)
			if req == nil {
				continue
			}
			e := &Endpoint{Method: strings.ToUpper(naoVazio(str(req["method"]), "GET")), Source: "postman"}
			bruta := urlPostman(req["url"])
			bruta = subVars(bruta, vars)
			cam, q := partirURL(bruta)
			e.Path, e.Query = cam, q
			e.Params = paramsCaminho(cam)
			if h, ok := req["header"].([]any); ok {
				for _, hh := range h {
					hm, _ := hh.(map[string]any)
					if hm == nil || boolOf(hm["disabled"]) {
						continue
					}
					k, v := str(hm["key"]), subVars(str(hm["value"]), vars)
					if k != "" && !cabProibido(k) {
						e.Headers = append(e.Headers, hdrKV{k, v})
					}
				}
			}
			if b, ok := req["body"].(map[string]any); ok {
				if raw := str(b["raw"]); raw != "" {
					e.Body = subVars(raw, vars)
					e.CType = "application/json"
					if !json.Valid([]byte(e.Body)) {
						e.CType = "text/plain"
					}
				}
			}
			out = append(out, e)
		}
	}
	arr, _ := d.raw["item"].([]any)
	anda(arr, 0)
	return out
}

func urlPostman(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case map[string]any:
		if raw := str(t["raw"]); raw != "" {
			return raw
		}
		host := strings.Join(strList(t["host"]), ".")
		cam := strings.Join(strList(t["path"]), "/")
		if cam != "" {
			cam = "/" + cam
		}
		return host + cam
	}
	return ""
}

func subVars(s string, vars map[string]string) string {
	return rePostmanVar.ReplaceAllStringFunc(s, func(m string) string {
		k := strings.TrimSpace(m[2 : len(m)-2])
		if v, ok := vars[k]; ok {
			return v
		}
		return m
	})
}

func partirURL(u string) (string, string) {
	s := u
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
		if j := strings.Index(s, "/"); j >= 0 {
			s = s[j:]
		} else {
			s = "/"
		}
	}
	if !strings.HasPrefix(s, "/") {
		if j := strings.Index(s, "/"); j >= 0 {
			s = s[j:]
		} else {
			s = "/" + s
		}
	}
	cam, q, _ := strings.Cut(s, "?")
	return cam, q
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func boolOf(v any) bool {
	b, _ := v.(bool)
	return b
}

func strList(v any) []string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, it := range arr {
		if s, ok := it.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func marshal(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func naoVazio(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func primeiros(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= n {
		return fmt.Sprintf("%q", s)
	}
	return fmt.Sprintf("%q…", s[:n])
}

var cabsProibidos = map[string]bool{
	"host": true, "content-length": true, "connection": true,
	"transfer-encoding": true, "keep-alive": true, "upgrade": true, "te": true,
	"accept-encoding": true, "cookie": true, "authorization": true,
}

func cabProibido(k string) bool { return cabsProibidos[strings.ToLower(k)] }
