package main

import (
	"errors"
	"fmt"
	"net/url"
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

func (r *Req) addr() string { return r.hostSemPorta() + ":" + r.porta() }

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
	corpo = strings.TrimRight(corpo, "\n")
	r.Body = []byte(corpo)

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
		if strings.HasPrefix(r.Proto, "HTTP/1") && strings.HasSuffix(r.Host, ":80") {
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
	var usuario string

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
		case a == "-u" || a == "--user":
			usuario = prox(&i)
		case a == "-d" || a == "--data" || a == "--data-raw" || a == "--data-binary" ||
			a == "--data-ascii" || a == "--data-urlencode":
			corpo = append(corpo, prox(&i))
		case a == "--json":
			corpo = append(corpo, prox(&i))
			r.set("Content-Type", "application/json")
			r.set("Accept", "application/json")
		case a == "--url":
			alvo = prox(&i)
		case a == "-G" || a == "--get":
			metodo = "GET"
		case a == "--http1.1":
			r.Proto = "HTTP/1.1"
		case a == "--http2" || a == "--http2-prior-knowledge":
			r.Proto = "HTTP/2"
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
	if usuario != "" {
		r.set("Authorization", "Basic "+base64Padrao(usuario))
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
		case c == '$' && i+1 < len(s) && s[i+1] == '\'':
			j := i + 2
			for j < len(s) && s[j] != '\'' {
				if s[j] == '\\' {
					j++
				}
				j++
			}
			lit := s[i+2 : min(j, len(s))]
			lit = strings.NewReplacer(`\n`, "\n", `\r`, "\r", `\t`, "\t", `\'`, "'", `\\`, `\`).Replace(lit)
			cur.WriteString(lit)
			temToken = true
			i = j + 1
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

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (r *Req) resumo() string {
	return fmt.Sprintf("%s %s://%s%s (%s, corpo %s bytes)",
		r.Method, r.Scheme, r.Host, r.Path, r.Proto, strconv.Itoa(len(r.Body)))
}
