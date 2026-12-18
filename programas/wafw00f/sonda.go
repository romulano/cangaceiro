package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

var cabecalhosPadrao = [][2]string{
	{"Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3"},
	{"User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:130.0) Gecko/20100101 Firefox/130.0"},
	{"Accept-Language", "en-US,en;q=0.5"},
	{"Upgrade-Insecure-Requests", "1"},
	{"Sec-Fetch-Dest", "document"},
	{"Sec-Fetch-Mode", "navigate"},
	{"Sec-Fetch-Site", "cross-site"},
	{"Priority", "u=0, i"},
	{"DNT", "1"},
}

const (
	payloadXSS  = `<script>alert("XSS");</script>`
	payloadSQLi = `UNION SELECT ALL FROM information_schema AND " or SLEEP(5) or "`
	payloadLFI  = `../../etc/passwd`
	payloadRCE  = `/bin/cat /etc/passwd; ping 127.0.0.1; curl google.com`
	payloadXXE  = `<!ENTITY xxe SYSTEM "file:///etc/shadow">]><pwn>&hack;</pwn>`
)

const tetoCorpo = 100 * 1024

type Resposta struct {
	Status  int
	Razao   string
	Header  http.Header
	Corpo   string
	URL     string
	Cookies []string
}

type Sonda struct {
	Alvo     string
	Caminho  string
	Timeout  time.Duration
	Redirect bool
	Extra    [][2]string
	Proxy    string

	Normal  *Resposta
	Ataque  *Resposta
	Pedidos int

	cli     *http.Client
	rnd     *rand.Rand
	mu      sync.Mutex
	reCache map[string]*regexp.Regexp
}

func NovaSonda(alvo string) *Sonda {
	return &Sonda{
		Alvo: alvo, Caminho: "/", Timeout: 7 * time.Second, Redirect: true,
		rnd:     rand.New(rand.NewSource(time.Now().UnixNano())),
		reCache: map[string]*regexp.Regexp{},
	}
}

func (s *Sonda) cliente() *http.Client {
	if s.cli != nil {
		return s.cli
	}
	tr := &http.Transport{
		Proxy:             http.ProxyFromEnvironment,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives: os.Getenv("REVEZADOR_POR_REQUEST") == "1",
		DialContext:       (&net.Dialer{Timeout: s.Timeout}).DialContext,
	}
	if s.Proxy != "" {
		if u, err := url.Parse(s.Proxy); err == nil {
			tr.Proxy = http.ProxyURL(u)
		}
	}
	s.cli = &http.Client{
		Transport: tr,
		Timeout:   s.Timeout,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if !s.Redirect {
				return http.ErrUseLastResponse
			}
			if len(via) >= 10 {
				return fmt.Errorf("redirects demais")
			}
			return nil
		},
	}
	return s.cli
}

func (s *Sonda) nomeAleatorio() string {
	const letras = "abcdefghijklmnopqrstuvwxyz"
	b := make([]byte, 8)
	for i := range b {
		b[i] = letras[s.rnd.Intn(len(letras))]
	}
	return string(b)
}

func (s *Sonda) pedir(caminho string, params [][2]string, semUA bool) *Resposta {
	bruta := strings.TrimRight(s.Alvo, "/")
	if caminho != "" {
		bruta += "/" + strings.TrimLeft(caminho, "/")
	} else {
		bruta += "/"
	}
	if len(params) > 0 {
		q := url.Values{}
		for _, p := range params {
			q.Set(p[0], p[1])
		}
		bruta += "?" + q.Encode()
	}

	req, err := http.NewRequest("GET", bruta, nil)
	if err != nil {
		return nil
	}
	if u, err := url.Parse(bruta); err == nil && strings.Contains(caminho, "..") {
		req.URL.Opaque = "//" + u.Host + strings.SplitN(strings.TrimPrefix(bruta, u.Scheme+"://"), "?", 2)[0][len(u.Host):]
	}

	for _, h := range cabecalhosPadrao {
		if semUA && strings.EqualFold(h[0], "User-Agent") {
			continue
		}
		req.Header.Set(h[0], h[1])
	}
	for _, h := range s.Extra {
		req.Header.Set(h[0], h[1])
	}
	if semUA {
		req.Header.Set("User-Agent", "")
	}

	resp, err := s.cliente().Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	s.mu.Lock()
	s.Pedidos++
	s.mu.Unlock()

	corpo, _ := io.ReadAll(io.LimitReader(resp.Body, tetoCorpo))
	r := &Resposta{
		Status: resp.StatusCode,
		Razao:  frase(resp.Status, resp.StatusCode),
		Header: resp.Header,
		Corpo:  string(corpo),
		URL:    resp.Request.URL.String(),
	}
	r.Cookies = resp.Header.Values("Set-Cookie")
	return r
}

func frase(status string, codigo int) string {
	pref := fmt.Sprintf("%d ", codigo)
	if strings.HasPrefix(status, pref) {
		return status[len(pref):]
	}
	return status
}

func (s *Sonda) PedidoNormal() *Resposta { return s.pedir(s.Caminho, nil, false) }

func (s *Sonda) SemUserAgent() *Resposta { return s.pedir(s.Caminho, nil, true) }

func (s *Sonda) AtaqueCentral() *Resposta {
	return s.pedir(s.Caminho, [][2]string{
		{s.nomeAleatorio(), payloadXSS},
		{s.nomeAleatorio(), payloadSQLi},
		{s.nomeAleatorio(), payloadLFI},
	}, false)
}

func (s *Sonda) AtaqueXSS() *Resposta {
	return s.pedir(s.Caminho, [][2]string{{s.nomeAleatorio(), payloadXSS}}, false)
}

func (s *Sonda) AtaqueSQLi() *Resposta {
	return s.pedir(s.Caminho, [][2]string{{s.nomeAleatorio(), payloadSQLi}}, false)
}

func (s *Sonda) AtaqueLFI() *Resposta {
	return s.pedir(s.Caminho+payloadLFI, nil, false)
}

func (s *Sonda) resp(ataque bool) *Resposta {
	if ataque {
		return s.Ataque
	}
	return s.Normal
}

func (s *Sonda) re(padrao string) *regexp.Regexp {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.reCache[padrao]; ok {
		return r
	}
	r, err := regexp.Compile("(?i)" + padrao)
	if err != nil {
		r = nil
	}
	s.reCache[padrao] = r
	return r
}

func (s *Sonda) Cabecalho(nome, padrao string, ataque bool) bool {
	r := s.resp(ataque)
	if r == nil {
		return false
	}
	var vals []string
	if strings.EqualFold(nome, "Set-Cookie") {
		vals = strings.Split(strings.Join(r.Header.Values("Set-Cookie"), ", "), ", ")
	} else {
		v := r.Header.Get(nome)
		if v == "" {
			if _, existe := r.Header[http.CanonicalHeaderKey(nome)]; !existe {
				return false
			}
		}
		vals = []string{v}
	}
	re := s.re(padrao)
	if re == nil {
		return false
	}
	for _, v := range vals {
		if re.MatchString(v) {
			return true
		}
	}
	return false
}

func (s *Sonda) Cookie(padrao string, ataque bool) bool {
	return s.Cabecalho("Set-Cookie", padrao, ataque)
}

func (s *Sonda) Conteudo(padrao string, ataque bool) bool {
	r := s.resp(ataque)
	if r == nil {
		return false
	}
	re := s.re(padrao)
	return re != nil && re.MatchString(r.Corpo)
}

func (s *Sonda) Status(codigo int, ataque bool) bool {
	r := s.resp(ataque)
	return r != nil && r.Status == codigo
}

func (s *Sonda) Razao(texto string, ataque bool) bool {
	r := s.resp(ataque)
	return r != nil && r.Razao == texto
}
