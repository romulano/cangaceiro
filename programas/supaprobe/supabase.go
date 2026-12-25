package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type cliente struct {
	base    string
	key     string
	bearer  string
	http    *http.Client
	verbose bool
}

func novoCliente(base, key string, timeout time.Duration, verbose bool) *cliente {
	return &cliente{
		base: strings.TrimRight(base, "/"),
		key:  key,
		http: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				Proxy:           http.ProxyFromEnvironment,
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
				DialContext:     (&net.Dialer{Timeout: 8 * time.Second}).DialContext,
			},
		},
		verbose: verbose,
	}
}

type resposta struct {
	Status  int
	Corpo   string
	Headers http.Header
}

func (c *cliente) req(ctx context.Context, metodo, caminho string, corpo []byte, extra map[string]string) (*resposta, error) {
	u := c.base + caminho
	var r io.Reader
	if corpo != nil {
		r = bytes.NewReader(corpo)
	}
	req, err := http.NewRequestWithContext(ctx, metodo, u, r)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "supaprobe/"+version)
	if c.key != "" {
		req.Header.Set("apikey", c.key)
		req.Header.Set("Authorization", "Bearer "+firstNonEmpty(c.bearer, c.key))
	}
	if corpo != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if c.verbose {
		fmt.Fprintf(stderrW, "[>] %s %s → %d (%d bytes)\n", metodo, caminho, resp.StatusCode, len(b))
	}
	return &resposta{Status: resp.StatusCode, Corpo: string(b), Headers: resp.Header}, nil
}

func (c *cliente) get(ctx context.Context, caminho string, extra map[string]string) (*resposta, error) {
	return c.req(ctx, "GET", caminho, nil, extra)
}

type Chave struct {
	Raw      string
	Formato  string
	Papel    string
	Ref      string
	Expira   time.Time
	Expirada bool
}

var (
	reJWT         = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{2,}`)
	rePublishable = regexp.MustCompile(`\bsb_publishable_[A-Za-z0-9_-]{10,}`)
	reSecret      = regexp.MustCompile(`\bsb_secret_[A-Za-z0-9_-]{10,}`)
	reURLProjeto  = regexp.MustCompile(`https?://([a-z0-9]{16,40})\.supabase\.(?:co|in|net)`)
	reURLQualquer = regexp.MustCompile(`(?i)https?://[A-Za-z0-9_.:-]+(?:/[A-Za-z0-9_.-]*)*`)
)

func lerChave(k string) Chave {
	c := Chave{Raw: k, Formato: "desconhecido"}
	switch {
	case rePublishable.MatchString(k):
		c.Formato, c.Papel = "publishable", "anon"
		return c
	case reSecret.MatchString(k):
		c.Formato, c.Papel = "secret", "service_role"
		return c
	case !reJWT.MatchString(k):
		return c
	}
	c.Formato = "jwt"
	partes := strings.Split(k, ".")
	if len(partes) < 2 {
		return c
	}
	raw, err := base64.RawURLEncoding.DecodeString(partes[1])
	if err != nil {
		return c
	}
	var claims map[string]any
	if json.Unmarshal(raw, &claims) != nil {
		return c
	}
	if v, ok := claims["role"].(string); ok {
		c.Papel = v
	}
	if v, ok := claims["ref"].(string); ok {
		c.Ref = v
	}
	if v, ok := claims["exp"].(float64); ok {
		c.Expira = time.Unix(int64(v), 0)
		c.Expirada = time.Now().After(c.Expira)
	}
	return c
}

func extrairDoTexto(txt string) (urls []string, chaves []string) {
	vistoU, vistoK := map[string]bool{}, map[string]bool{}
	junta := func(u string) {
		u = strings.TrimRight(u, `"'`+"`,;)")
		if u == "" || vistoU[u] {
			return
		}
		vistoU[u], urls = true, append(urls, u)
	}
	for _, m := range reURLProjeto.FindAllString(txt, -1) {
		junta(m)
	}
	for _, m := range regexp.MustCompile(`(?i)(?:supabase[_-]?url|api[_-]?url)["'\s:=]+(https?://[A-Za-z0-9_.:-]+)`).FindAllStringSubmatch(txt, -1) {
		junta(m[1])
	}
	for _, m := range reURLQualquer.FindAllString(txt, -1) {
		if strings.Contains(m, "/rest/v1") || strings.Contains(m, "/auth/v1") || strings.Contains(m, "/storage/v1") {
			if i := strings.Index(m, "/rest/v1"); i > 0 {
				junta(m[:i])
			} else if i := strings.Index(m, "/auth/v1"); i > 0 {
				junta(m[:i])
			} else if i := strings.Index(m, "/storage/v1"); i > 0 {
				junta(m[:i])
			}
		}
	}
	posDaChave := -1
	for _, re := range []*regexp.Regexp{reJWT, rePublishable, reSecret} {
		for _, loc := range re.FindAllStringIndex(txt, -1) {
			m := txt[loc[0]:loc[1]]
			if k := lerChave(m); k.Papel == "" && k.Formato == "jwt" {
				continue
			}
			if !vistoK[m] {
				vistoK[m], chaves = true, append(chaves, m)
			}
			if posDaChave < 0 {
				posDaChave = loc[0]
			}
		}
	}

	if len(urls) == 0 && posDaChave >= 0 {
		if u := urlMaisProxima(txt, posDaChave); u != "" {
			junta(u)
		}
	}
	return urls, chaves
}

var hostsDeTerceiro = []string{
	"cdn.", "cdnjs", "unpkg.com", "jsdelivr", "googleapis.com", "gstatic.com",
	"google-analytics", "googletagmanager", "sentry.io", "cloudflare.com",
	"jquery.com", "bootstrapcdn", "fontawesome", "polyfill.io", "vercel.app/_",
	"schema.org", "w3.org", "github.com", "npmjs",
}

func urlMaisProxima(txt string, pos int) string {
	const janela = 600
	melhor, dist := "", janela+1
	for _, loc := range reURLQualquer.FindAllStringIndex(txt, -1) {
		u := strings.TrimRight(txt[loc[0]:loc[1]], `"'`+"`,;)")
		low := strings.ToLower(u)
		ehTerceiro := false
		for _, t := range hostsDeTerceiro {
			if strings.Contains(low, t) {
				ehTerceiro = true
				break
			}
		}
		if ehTerceiro {
			continue
		}
		if i := strings.Index(u, "://"); i >= 0 && strings.Contains(u[i+3:], "/") {
			continue
		}
		d := pos - loc[0]
		if d < 0 {
			d = -d
		}
		if d <= janela && d < dist {
			melhor, dist = u, d
		}
	}
	return melhor
}

type Instancia struct {
	URL        string
	EhSupabase bool
	Evidencia  []string
	GoTrue     string
	Storage    string

	ErroRede error
}

func (c *cliente) identificar(ctx context.Context) Instancia {
	inst := Instancia{URL: c.base}
	var erros []error
	registrar := func(err error) {
		if err != nil {
			erros = append(erros, err)
		}
	}

	if r, err := c.get(ctx, "/rest/v1/", nil); err != nil {
		registrar(err)
	} else {
		corpo := strings.ToLower(r.Corpo)
		switch {
		case strings.Contains(corpo, "no api key found"):
			inst.EhSupabase = true
			inst.Evidencia = append(inst.Evidencia, "/rest/v1/ responde o erro de chave ausente do Kong/PostgREST")
		case r.Status == 200 && strings.Contains(corpo, "swagger"):
			inst.EhSupabase = true
			inst.Evidencia = append(inst.Evidencia, "/rest/v1/ devolve a especificação OpenAPI do PostgREST")
		case strings.Contains(corpo, "postgrest"), strings.Contains(r.Headers.Get("Server"), "postgrest"):
			inst.EhSupabase = true
			inst.Evidencia = append(inst.Evidencia, "/rest/v1/ é servido por PostgREST")
		}
	}

	if r, err := c.get(ctx, "/auth/v1/health", nil); err != nil {
		registrar(err)
	} else if r.Status == 200 {
		var h struct{ Name, Version, Description string }
		if json.Unmarshal([]byte(r.Corpo), &h) == nil && h.Name != "" {
			inst.EhSupabase = true
			inst.GoTrue = strings.TrimSpace(h.Name + " " + h.Version)
			inst.Evidencia = append(inst.Evidencia, "/auth/v1/health identifica "+inst.GoTrue)
		}
	}

	if r, err := c.get(ctx, "/storage/v1/version", nil); err != nil {
		registrar(err)
	} else if r.Status == 200 && len(r.Corpo) < 64 {
		inst.EhSupabase = true
		inst.Storage = strings.TrimSpace(strings.Trim(r.Corpo, `"`))
		inst.Evidencia = append(inst.Evidencia, "/storage/v1/version responde "+inst.Storage)
	}

	if !inst.EhSupabase && len(erros) == 3 {
		inst.ErroRede = erros[0]
	}
	return inst
}

func explicarErroDeRede(alvo string, err error) (causa, saida string) {
	msg := strings.ToLower(err.Error())
	host := alvo
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	nome := strings.SplitN(host, ":", 2)[0]
	switch {
	case strings.Contains(msg, "no such host"), strings.Contains(msg, "server misbehaving"):
		return "o nome " + nome + " não resolve nesta máquina",
			"registre o nome→IP com a ferramenta etc_hosts do Cangaceiro (nunca editando /etc/hosts à mão) e rode de novo"
	case strings.Contains(msg, "connection refused"):
		return "a conexão com " + host + " foi recusada",
			"confira a porta: 8000 é o Kong self-hosted, 54321 o supabase local, 443 a nuvem. `portscan " + nome + "` mostra o que está aberto"
	case strings.Contains(msg, "timeout"), strings.Contains(msg, "deadline exceeded"), strings.Contains(msg, "i/o timeout"):
		return "a conexão com " + host + " estourou o tempo",
			"confira a VPN (a tun0 está de pé?) e o firewall do alvo; `-timeout <s>` aumenta a espera"
	case strings.Contains(msg, "no route to host"), strings.Contains(msg, "network is unreachable"):
		return "não há rota até " + host,
			"a VPN provavelmente caiu — confira a tun0 antes de repetir"
	}
	return "não consegui falar com " + host, "erro de rede: " + err.Error()
}

type ConfigAuth struct {
	DisableSignup    bool            `json:"disable_signup"`
	MailerAutoconfim bool            `json:"mailer_autoconfirm"`
	PhoneAutoconfirm bool            `json:"phone_autoconfirm"`
	MFAEnabled       bool            `json:"mfa_enabled"`
	SAMLEnabled      bool            `json:"saml_enabled"`
	External         map[string]bool `json:"external"`
}

func (c *cliente) authSettings(ctx context.Context) (*ConfigAuth, error) {
	r, err := c.get(ctx, "/auth/v1/settings", nil)
	if err != nil {
		return nil, err
	}
	if r.Status != 200 {
		return nil, fmt.Errorf("/auth/v1/settings respondeu %d", r.Status)
	}
	var cfg ConfigAuth
	if err := json.Unmarshal([]byte(r.Corpo), &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (cfg *ConfigAuth) provedoresAtivos() []string {
	var out []string
	for nome, ativo := range cfg.External {
		if ativo {
			out = append(out, nome)
		}
	}
	sortStrings(out)
	return out
}

type Acesso struct {
	Tabela  string
	Status  int
	Legivel bool
	Existe  bool
	Linhas  int
	Colunas []string
	Amostra string
	Erro    string
	Code    string
}

const (
	codePermissao  = "42501"
	codeNaoExiste  = "PGRST205"
	codeSchemaFora = "PGRST106"
)

type erroPostgREST struct {
	Message string `json:"message"`
	Code    string `json:"code"`
	Hint    string `json:"hint"`
	Details string `json:"details"`
}

func (c *cliente) testarTabela(ctx context.Context, tabela string) Acesso {
	a := Acesso{Tabela: tabela, Linhas: -1}
	r, err := c.get(ctx, "/rest/v1/"+tabela+"?select=*", map[string]string{
		"Prefer": "count=exact",
		"Range":  "0-0",
	})
	if err != nil {
		a.Erro = err.Error()
		return a
	}
	a.Status = r.Status

	if r.Status == 200 || r.Status == 206 {
		a.Legivel, a.Existe = true, true
		a.Linhas = totalDoContentRange(r.Headers.Get("Content-Range"))
		a.Colunas, a.Amostra = colunasEAmostra(r.Corpo)
		return a
	}

	var e erroPostgREST
	_ = json.Unmarshal([]byte(r.Corpo), &e)
	a.Erro, a.Code = e.Message, e.Code
	switch {
	case e.Code == codeNaoExiste:
		a.Existe = false
	case e.Code == codePermissao || r.Status == 401 || r.Status == 403:
		a.Existe = true
	}
	return a
}

func totalDoContentRange(v string) int {
	i := strings.LastIndex(v, "/")
	if i < 0 {
		return -1
	}
	n, err := strconv.Atoi(strings.TrimSpace(v[i+1:]))
	if err != nil {
		return -1
	}
	return n
}

func colunasEAmostra(corpo string) ([]string, string) {
	var linhas []map[string]any
	if json.Unmarshal([]byte(corpo), &linhas) != nil || len(linhas) == 0 {
		return nil, ""
	}
	var cols []string
	for k := range linhas[0] {
		cols = append(cols, k)
	}
	sortStrings(cols)
	b, _ := json.Marshal(linhas[0])
	return cols, clip(string(b), 300)
}

var colunasSensiveis = []string{
	"password", "passwd", "senha", "password_hash", "hash", "salt",
	"token", "access_token", "refresh_token", "api_key", "apikey", "secret",
	"private_key", "otp", "otp_secret", "mfa_secret", "session",
	"credit_card", "card_number", "cvv", "iban", "ssn", "cpf", "rg",
	"email", "phone", "telefone", "birth_date", "address", "endereco",
}

func colunasSensiveisDe(cols []string) []string {
	var out []string
	for _, c := range cols {
		low := strings.ToLower(c)
		for _, s := range colunasSensiveis {
			if low == s || strings.HasSuffix(low, "_"+s) || strings.HasPrefix(low, s+"_") {
				out = append(out, c)
				break
			}
		}
	}
	return out
}

func normalizarAlvo(bruto string, porta int) (string, error) {
	alvo := strings.TrimSpace(bruto)
	if alvo == "" {
		return "", fmt.Errorf("alvo vazio")
	}

	esquema := ""
	if i := strings.Index(alvo, "://"); i >= 0 {
		esquema, alvo = strings.ToLower(alvo[:i]), alvo[i+3:]
		if esquema != "http" && esquema != "https" {
			return "", fmt.Errorf("esquema %q não é http nem https", esquema)
		}
	}
	if i := strings.IndexAny(alvo, "/?#"); i >= 0 {
		alvo = alvo[:i]
	}
	if alvo == "" {
		return "", fmt.Errorf("%q não tem host", bruto)
	}

	host, portaNoAlvo := alvo, 0
	if strings.HasPrefix(alvo, "[") {
		if i := strings.LastIndex(alvo, "]"); i > 0 {
			host = alvo[:i+1]
			if resto := alvo[i+1:]; strings.HasPrefix(resto, ":") {
				n, err := strconv.Atoi(resto[1:])
				if err != nil || n < 1 || n > 65535 {
					return "", fmt.Errorf("porta inválida em %q", bruto)
				}
				portaNoAlvo = n
			}
		}
	} else if i := strings.LastIndex(alvo, ":"); i >= 0 {
		n, err := strconv.Atoi(alvo[i+1:])
		if err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("porta inválida em %q", bruto)
		}
		host, portaNoAlvo = alvo[:i], n
	}
	if host == "" {
		return "", fmt.Errorf("%q não tem host", bruto)
	}

	p := portaNoAlvo
	if p == 0 {
		p = porta
	}
	if p == 0 {
		p = 80
		if esquema == "https" {
			p = 443
		}
	}
	if esquema == "" {
		esquema = "http"
		if p == 443 {
			esquema = "https"
		}
	}
	if (esquema == "http" && p == 80) || (esquema == "https" && p == 443) {
		return esquema + "://" + host, nil
	}
	return esquema + "://" + host + ":" + strconv.Itoa(p), nil
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}
