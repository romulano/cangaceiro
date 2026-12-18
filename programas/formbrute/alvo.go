package main

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"
)

const maxCorpo = 512 << 10

type Pagina struct {
	URL     string
	Status  int
	Corpo   string
	Header  http.Header
	Cookies []string
	Ms      int64
}

type Alvo struct {
	Tipo        string
	Pagina      string
	Envio       string
	Metodo      string
	Form        *Form
	Chaves      [2]string
	Titulo      string
	UsuarioFixo string
	Dinamico    bool
	Sessao      bool
	Emails      []string
}

func novoTransporte(o opcoes) (*http.Transport, error) {
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:        o.threads * 2,
		MaxIdleConnsPerHost: o.threads * 2,
		MaxConnsPerHost:     o.threads * 2,
		IdleConnTimeout:     30 * time.Second,
		DialContext:         (&net.Dialer{Timeout: o.timeout, KeepAlive: 30 * time.Second}).DialContext,
	}
	if o.proxy != "" {
		u, err := url.Parse(o.proxy)
		if err != nil {
			return nil, err
		}
		tr.Proxy = http.ProxyURL(u)
	}
	return tr, nil
}

func novoCliente(tr *http.Transport, timeout time.Duration) *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{
		Transport:     tr,
		Timeout:       timeout,
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (b *bruteforce) req(ctx context.Context, cli *http.Client, metodo, alvo, corpo, ctype string, extra map[string]string) (*Pagina, error) {
	var body io.Reader
	if corpo != "" {
		body = strings.NewReader(corpo)
	}
	req, err := http.NewRequestWithContext(ctx, metodo, alvo, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", b.o.userAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	for _, h := range b.o.headers {
		if k, v, ok := strings.Cut(h, ":"); ok {
			req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
	if b.o.cookie != "" {
		req.Header.Set("Cookie", b.o.cookie)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	t0 := time.Now()
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	dados, err := io.ReadAll(io.LimitReader(resp.Body, maxCorpo))
	if err != nil {
		return nil, err
	}
	var nomes []string
	for _, c := range resp.Cookies() {
		nomes = append(nomes, c.Name)
	}
	return &Pagina{
		URL:     resp.Request.URL.String(),
		Status:  resp.StatusCode,
		Corpo:   string(dados),
		Header:  resp.Header,
		Cookies: nomes,
		Ms:      time.Since(t0).Milliseconds(),
	}, nil
}

func (b *bruteforce) obter(ctx context.Context, cli *http.Client, alvo string) (*Pagina, error) {
	atual := alvo
	for salto := 0; salto < 5; salto++ {
		p, err := b.req(ctx, cli, "GET", atual, "", "", nil)
		if err != nil {
			return nil, err
		}
		loc := p.Header.Get("Location")
		if p.Status >= 300 && p.Status < 400 && loc != "" {
			prox, err := resolver(atual, loc)
			if err != nil || prox == atual {
				return p, nil
			}
			atual = prox
			continue
		}
		return p, nil
	}
	return b.req(ctx, cli, "GET", atual, "", "", nil)
}

func resolver(base, ref string) (string, error) {
	bu, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	ru, err := url.Parse(strings.TrimSpace(ref))
	if err != nil {
		return "", err
	}
	return bu.ResolveReference(ru).String(), nil
}

func ehBasic(p *Pagina) bool {
	if p.Status != 401 {
		return false
	}
	return strings.Contains(strings.ToLower(p.Header.Get("WWW-Authenticate")), "basic")
}

func melhorForm(forms []Form) *Form {
	var so *Form
	for i := range forms {
		f := &forms[i]
		if !f.EhLogin() {
			continue
		}
		if f.IdxUsuario >= 0 {
			return f
		}
		if so == nil {
			so = f
		}
	}
	return so
}

func (b *bruteforce) descobrir(ctx context.Context) (*Alvo, error) {
	cli := novoCliente(b.tr, b.o.timeout)
	p, err := b.obter(ctx, cli, b.o.url)
	if err != nil {
		return nil, err
	}
	if a := b.doPagina(ctx, cli, p); a != nil {
		return a, nil
	}
	if b.o.descobrir {
		if a := b.varrerCaminhos(ctx, p.URL); a != nil {
			return a, nil
		}
	}
	if b.o.api {
		if a := b.tentarAPI(ctx, cli, p); a != nil {
			return a, nil
		}
	}
	return nil, nil
}

func (b *bruteforce) doPagina(ctx context.Context, cli *http.Client, p *Pagina) *Alvo {
	if ehBasic(p) {
		return &Alvo{Tipo: "basic", Pagina: p.URL, Envio: p.URL, Metodo: "GET", Titulo: titulo(p.Corpo)}
	}
	f := melhorForm(extrairForms(p.Corpo))
	if f == nil || f.Solto && f.IdxSenha < 0 {
		return nil
	}
	envio := p.URL
	if f.Action != "" {
		if u, err := resolver(p.URL, f.Action); err == nil {
			envio = u
		}
	}
	a := &Alvo{
		Tipo:        "form",
		Pagina:      p.URL,
		Envio:       envio,
		Metodo:      f.Metodo,
		Form:        f,
		Titulo:      titulo(p.Corpo),
		UsuarioFixo: f.UsuarioPreSetado(),
		Sessao:      len(p.Cookies) > 0,
		Emails:      emailsDe(p.Corpo),
	}
	if f.Solto {
		a.Metodo = "POST"
	}
	a.Dinamico = b.tokenMuda(ctx, cli, a)
	return a
}

func (b *bruteforce) tokenMuda(ctx context.Context, cli *http.Client, a *Alvo) bool {
	ocultos := a.Form.Ocultos()
	if len(ocultos) == 0 {
		return false
	}
	novo := novoCliente(b.tr, b.o.timeout)
	p, err := b.obter(ctx, novo, a.Pagina)
	if err != nil {
		return false
	}
	f := melhorForm(extrairForms(p.Corpo))
	if f == nil {
		return false
	}
	antes := map[string]string{}
	for _, c := range ocultos {
		antes[c.Nome] = c.Valor
	}
	for _, c := range f.Ocultos() {
		if v, ok := antes[c.Nome]; ok && v != c.Valor {
			return true
		}
	}
	return false
}

func (b *bruteforce) varrerCaminhos(ctx context.Context, base string) *Alvo {
	bu, err := url.Parse(base)
	if err != nil {
		return nil
	}
	tipo := make(chan *Alvo, len(caminhosLogin))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	ctx, cancelar := context.WithCancel(ctx)
	defer cancelar()

	for _, c := range caminhosLogin {
		u := *bu
		u.Path = c
		u.RawQuery = ""
		alvo := u.String()
		if alvo == base {
			continue
		}
		wg.Add(1)
		go func(alvo string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			cli := novoCliente(b.tr, b.o.timeout)
			p, err := b.obter(ctx, cli, alvo)
			if err != nil || p.Status >= 400 && p.Status != 401 {
				return
			}
			if a := b.doPagina(ctx, cli, p); a != nil {
				select {
				case tipo <- a:
				default:
				}
			}
		}(alvo)
	}
	wg.Wait()
	close(tipo)

	var melhor *Alvo
	for a := range tipo {
		if melhor == nil || nota(a) > nota(melhor) ||
			nota(a) == nota(melhor) && len(a.Envio) < len(melhor.Envio) {
			melhor = a
		}
	}
	return melhor
}

func nota(a *Alvo) int {
	switch {
	case a.Tipo == "form" && a.Form != nil && a.Form.IdxUsuario >= 0:
		return 3
	case a.Tipo == "form":
		return 2
	default:
		return 1
	}
}

func (b *bruteforce) tentarAPI(ctx context.Context, cli *http.Client, p *Pagina) *Alvo {
	docs := []string{p.Corpo}
	for i, src := range scriptsDe(p.Corpo) {
		if i >= 6 {
			break
		}
		u, err := resolver(p.URL, src)
		if err != nil {
			continue
		}
		js, err := b.req(ctx, cli, "GET", u, "", "", nil)
		if err == nil && js.Status == 200 {
			docs = append(docs, js.Corpo)
		}
	}
	vistos := map[string]bool{}
	var eps []string
	for _, d := range docs {
		for _, e := range endpointsAuth(d) {
			if !vistos[e] {
				vistos[e] = true
				eps = append(eps, e)
			}
		}
	}
	for _, ep := range eps {
		u, err := resolver(p.URL, ep)
		if err != nil {
			continue
		}
		for _, ch := range chavesAPI {
			corpo := `{"` + ch[0] + `":"formbrute","` + ch[1] + `":"formbrute-calibra"}`
			r, err := b.req(ctx, cli, "POST", u, corpo, "application/json", nil)
			if err != nil {
				continue
			}
			if r.Status == 404 || r.Status == 405 || r.Status >= 500 {
				continue
			}
			return &Alvo{Tipo: "api", Pagina: p.URL, Envio: u, Metodo: "POST",
				Chaves: ch, Titulo: titulo(p.Corpo), Emails: emailsDe(p.Corpo)}
		}
	}
	return nil
}
