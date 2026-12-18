package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

type hdr struct{ K, V string }

type Req struct {
	Method  string
	Path    string
	Proto   string
	Headers []hdr
	Body    []byte
	Host    string
	Scheme  string
}

func (r *Req) clone() *Req {
	c := *r
	c.Headers = append([]hdr(nil), r.Headers...)
	c.Body = append([]byte(nil), r.Body...)
	return &c
}

func (r *Req) get(k string) string {
	for _, h := range r.Headers {
		if strings.EqualFold(h.K, k) {
			return h.V
		}
	}
	return ""
}

func (r *Req) del(k string) {
	out := r.Headers[:0]
	for _, h := range r.Headers {
		if !strings.EqualFold(h.K, k) {
			out = append(out, h)
		}
	}
	r.Headers = out
}

func (r *Req) set(k, v string) {
	for i := range r.Headers {
		if strings.EqualFold(r.Headers[i].K, k) {
			r.Headers[i].V = v
			return
		}
	}
	r.Headers = append(r.Headers, hdr{k, v})
}

func (r *Req) porta() string {
	if i := strings.LastIndex(r.Host, ":"); i > 0 && !strings.Contains(r.Host[i:], "]") {
		return r.Host[i+1:]
	}
	if r.Scheme == "http" {
		return "80"
	}
	return "443"
}

func (r *Req) hostSemPorta() string {
	if i := strings.LastIndex(r.Host, ":"); i > 0 && !strings.Contains(r.Host[i:], "]") {
		return r.Host[:i]
	}
	return r.Host
}

func (r *Req) urlCompleta() string { return r.Scheme + "://" + r.Host + r.Path }

func (r *Req) resumo() string {
	return fmt.Sprintf("%s %s (corpo %s bytes)", r.Method, r.urlCompleta(), strconv.Itoa(len(r.Body)))
}

var proibidos = map[string]bool{
	"connection": true, "proxy-connection": true, "keep-alive": true,
	"transfer-encoding": true, "upgrade": true, "te": true,
	"content-length": true, "host": true,
}

func parseEntrada(raw []byte) (*Req, error) {
	s := strings.TrimLeft(string(raw), " \t\r\n")
	if strings.HasPrefix(s, "curl") {
		return parseCurl(s)
	}
	return parseRaw(s)
}

func parseRaw(s string) (*Req, error) {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	cabeca, corpo, _ := strings.Cut(s, "\n\n")
	linhas := strings.Split(cabeca, "\n")
	if len(linhas) == 0 || strings.TrimSpace(linhas[0]) == "" {
		return nil, errors.New("arquivo vazio ou sem linha de pedido")
	}
	campos := strings.Fields(strings.TrimSpace(linhas[0]))
	if len(campos) < 2 {
		return nil, fmt.Errorf("linha de pedido inválida: %q", linhas[0])
	}
	r := &Req{Method: strings.ToUpper(campos[0]), Path: campos[1], Proto: "HTTP/1.1"}
	if len(campos) >= 3 {
		r.Proto = strings.ToUpper(campos[2])
	}
	for _, l := range linhas[1:] {
		if strings.TrimSpace(l) == "" {
			continue
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			return nil, fmt.Errorf("cabeçalho sem ':': %q", l)
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if strings.EqualFold(k, "host") {
			r.Host = v
			continue
		}
		if proibidos[strings.ToLower(k)] {
			continue
		}
		r.Headers = append(r.Headers, hdr{k, v})
	}
	r.Body = []byte(strings.TrimRight(corpo, "\n"))

	if strings.HasPrefix(r.Path, "http://") || strings.HasPrefix(r.Path, "https://") {
		u, err := url.Parse(r.Path)
		if err != nil {
			return nil, err
		}
		r.Scheme, r.Host = u.Scheme, u.Host
		r.Path = u.RequestURI()
	}
	if r.Host == "" {
		return nil, errors.New("sem cabeçalho Host e sem URL absoluta na linha de pedido")
	}
	if r.Scheme == "" {
		r.Scheme = "https"
		if strings.HasSuffix(r.Host, ":80") || strings.HasSuffix(r.Host, ":8080") {
			r.Scheme = "http"
		}
	}
	return r, nil
}

func parseCurl(s string) (*Req, error) {
	args, err := tokenizar(s)
	if err != nil {
		return nil, err
	}
	if len(args) == 0 || args[0] != "curl" {
		return nil, errors.New("não parece um comando curl")
	}
	r := &Req{Proto: "HTTP/1.1"}
	var alvo, metodo string
	var corpo []string

	prox := func(i *int) string {
		if *i+1 < len(args) {
			*i++
			return args[*i]
		}
		return ""
	}
	for i := 1; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-X" || a == "--request":
			metodo = strings.ToUpper(prox(&i))
		case a == "-H" || a == "--header":
			k, v, ok := strings.Cut(prox(&i), ":")
			if !ok {
				continue
			}
			k, v = strings.TrimSpace(k), strings.TrimSpace(v)
			if strings.EqualFold(k, "host") {
				r.Host = v
			} else if !proibidos[strings.ToLower(k)] {
				r.Headers = append(r.Headers, hdr{k, v})
			}
		case a == "-b" || a == "--cookie":
			r.Headers = append(r.Headers, hdr{"Cookie", prox(&i)})
		case a == "-A" || a == "--user-agent":
			r.Headers = append(r.Headers, hdr{"User-Agent", prox(&i)})
		case a == "-e" || a == "--referer":
			r.Headers = append(r.Headers, hdr{"Referer", prox(&i)})
		case a == "-d" || a == "--data" || a == "--data-raw" || a == "--data-binary" ||
			a == "--data-ascii" || a == "--data-urlencode":
			corpo = append(corpo, prox(&i))
		case a == "--json":
			corpo = append(corpo, prox(&i))
			r.set("Content-Type", "application/json")
		case a == "--url":
			alvo = prox(&i)
		case a == "-G" || a == "--get":
			metodo = "GET"
		case a == "-k" || a == "--insecure" || a == "--compressed" || a == "-s" ||
			a == "--silent" || a == "-i" || a == "-v" || a == "-L" || a == "--location":
		case strings.HasPrefix(a, "-"):
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "http") {
				i++
			}
		default:
			if alvo == "" {
				alvo = a
			}
		}
	}
	if alvo == "" {
		return nil, errors.New("comando curl sem URL")
	}
	if !strings.Contains(alvo, "://") {
		alvo = "https://" + alvo
	}
	u, err := url.Parse(alvo)
	if err != nil {
		return nil, err
	}
	r.Scheme = u.Scheme
	if r.Host == "" {
		r.Host = u.Host
	}
	r.Path = u.RequestURI()
	if len(corpo) > 0 {
		r.Body = []byte(strings.Join(corpo, "&"))
		if r.get("Content-Type") == "" {
			r.set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if metodo == "" {
		if len(r.Body) > 0 {
			metodo = "POST"
		} else {
			metodo = "GET"
		}
	}
	r.Method = metodo
	return r, nil
}

func tokenizar(s string) ([]string, error) {
	var out []string
	var cur strings.Builder
	temToken := false
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s) && (s[i+1] == '\n' || s[i+1] == '\r'):
			i += 2
			for i < len(s) && (s[i] == '\n' || s[i] == '\r') {
				i++
			}
		case c == '$' && i+1 < len(s) && s[i+1] == '\'':
			j := i + 2
			for j < len(s) && s[j] != '\'' {
				if s[j] == '\\' {
					j++
				}
				j++
			}
			fim := j
			if fim > len(s) {
				fim = len(s)
			}
			lit := s[i+2 : fim]
			lit = strings.NewReplacer(`\n`, "\n", `\r`, "\r", `\t`, "\t", `\'`, "'", `\\`, `\`).Replace(lit)
			cur.WriteString(lit)
			temToken = true
			i = j + 1
		case c == '\\' && i+1 < len(s):
			cur.WriteByte(s[i+1])
			temToken = true
			i += 2
		case c == '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return nil, errors.New("aspas simples não fechadas")
			}
			cur.WriteString(s[i+1 : i+1+j])
			temToken = true
			i += j + 2
		case c == '"':
			i++
			for i < len(s) && s[i] != '"' {
				if s[i] == '\\' && i+1 < len(s) {
					cur.WriteByte(s[i+1])
					i += 2
					continue
				}
				cur.WriteByte(s[i])
				i++
			}
			if i >= len(s) {
				return nil, errors.New("aspas duplas não fechadas")
			}
			temToken = true
			i++
		case unicode.IsSpace(rune(c)):
			if temToken {
				out = append(out, cur.String())
				cur.Reset()
				temToken = false
			}
			i++
		default:
			cur.WriteByte(c)
			temToken = true
			i++
		}
	}
	if temToken {
		out = append(out, cur.String())
	}
	return out, nil
}

func injetar(base *Req, ponto, valor string) (*Req, error) {
	tipo, nome, ok := strings.Cut(ponto, ":")
	if !ok || nome == "" {
		return nil, fmt.Errorf("ponto inválido %q: use query:<n>, json:<caminho>, form:<n>, header:<N> ou body:<marcador>", ponto)
	}
	r := base.clone()
	switch strings.ToLower(tipo) {
	case "query":
		cam, q, _ := strings.Cut(r.Path, "?")
		vals, err := url.ParseQuery(q)
		if err != nil {
			return nil, fmt.Errorf("query da requisição não é parseável: %v", err)
		}
		vals.Set(nome, valor)
		r.Path = cam + "?" + vals.Encode()
		return r, nil
	case "header":
		r.set(nome, valor)
		return r, nil
	case "form":
		vals, err := url.ParseQuery(string(r.Body))
		if err != nil {
			return nil, fmt.Errorf("corpo não é form urlencoded: %v", err)
		}
		vals.Set(nome, valor)
		r.Body = []byte(vals.Encode())
		if r.get("Content-Type") == "" {
			r.set("Content-Type", "application/x-www-form-urlencoded")
		}
		return r, nil
	case "json":
		var doc any
		if len(strings.TrimSpace(string(r.Body))) == 0 {
			doc = map[string]any{}
		} else if err := json.Unmarshal(r.Body, &doc); err != nil {
			return nil, fmt.Errorf("corpo não é JSON: %v", err)
		}
		m, ok := doc.(map[string]any)
		if !ok {
			return nil, errors.New("corpo JSON não é um objeto")
		}
		if err := setJSON(m, strings.Split(nome, "."), valor); err != nil {
			return nil, err
		}
		b, err := json.Marshal(m)
		if err != nil {
			return nil, err
		}
		r.Body = b
		if r.get("Content-Type") == "" {
			r.set("Content-Type", "application/json")
		}
		return r, nil
	case "body":
		if !strings.Contains(string(r.Body), nome) {
			return nil, fmt.Errorf("marcador %q não existe no corpo", nome)
		}
		r.Body = []byte(strings.ReplaceAll(string(r.Body), nome, valor))
		return r, nil
	}
	return nil, fmt.Errorf("tipo de ponto desconhecido: %q", tipo)
}

func setJSON(m map[string]any, caminho []string, valor string) error {
	if len(caminho) == 1 {
		m[caminho[0]] = valor
		return nil
	}
	sub, ok := m[caminho[0]].(map[string]any)
	if !ok {
		sub = map[string]any{}
		m[caminho[0]] = sub
	}
	return setJSON(sub, caminho[1:], valor)
}

func pontosPossiveis(r *Req) []string {
	var out []string
	if _, q, ok := strings.Cut(r.Path, "?"); ok && q != "" {
		if vals, err := url.ParseQuery(q); err == nil {
			for k := range vals {
				out = append(out, "query:"+k)
			}
		}
	}
	ct := strings.ToLower(r.get("Content-Type"))
	if strings.Contains(ct, "json") || strings.HasPrefix(strings.TrimSpace(string(r.Body)), "{") {
		var doc any
		if err := json.Unmarshal(r.Body, &doc); err == nil {
			if m, ok := doc.(map[string]any); ok {
				out = append(out, caminhosJSON(m, "")...)
			}
		}
	} else if len(r.Body) > 0 {
		if vals, err := url.ParseQuery(string(r.Body)); err == nil {
			for k := range vals {
				out = append(out, "form:"+k)
			}
		}
	}
	for _, h := range r.Headers {
		l := strings.ToLower(h.K)
		if l == "authorization" || l == "cookie" || l == "content-type" || l == "accept" {
			continue
		}
		out = append(out, "header:"+h.K)
	}
	sort.Strings(out)
	return out
}

func caminhosJSON(m map[string]any, prefixo string) []string {
	var out []string
	for k, v := range m {
		p := k
		if prefixo != "" {
			p = prefixo + "." + k
		}
		if sub, ok := v.(map[string]any); ok {
			out = append(out, caminhosJSON(sub, p)...)
			continue
		}
		out = append(out, "json:"+p)
	}
	return out
}
