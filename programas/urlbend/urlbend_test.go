package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const oColetorPublico = "127.7.7.7"

type saas struct {
	t         *testing.T
	corrigido bool
	interno   string

	mu       sync.Mutex
	seq      int
	entregas []string
}

func (s *saas) handler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method"}`, http.StatusMethodNotAllowed)
		return
	}
	var corpo struct {
		Nome     string `json:"name"`
		Endpoint string `json:"endpoint"`
	}
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	if err := json.Unmarshal(b, &corpo); err != nil {
		s.recusar(w, "corpo não é JSON")
		return
	}
	if motivo := s.validar(corpo.Endpoint); motivo != "" {
		s.recusar(w, motivo)
		return
	}
	s.mu.Lock()
	s.seq++
	id := fmt.Sprintf("wh_%04d", s.seq)
	s.mu.Unlock()
	go s.entregar(corpo.Endpoint)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	fmt.Fprintf(w, `{"id":%q,"endpoint":%q}`, id, corpo.Endpoint)
}

func (s *saas) recusar(w http.ResponseWriter, motivo string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	fmt.Fprintf(w, `{"error":%q}`, motivo)
}

func (s *saas) validar(raw string) string {
	if s.corrigido {
		return validaEstrito(raw)
	}
	return validaBlacklist(raw)
}

func validaBlacklist(raw string) string {
	u, err := urlParse(raw)
	if err != nil {
		return "URL inválida"
	}
	if u.esquema != "http" && u.esquema != "https" {
		return "esquema não permitido: " + u.esquema
	}
	if u.host == "" {
		return "URL sem host"
	}
	for _, proibido := range []string{"127.0.0.1", "localhost", "::1", "0.0.0.0"} {
		if strings.EqualFold(u.host, proibido) {
			return "host proibido: " + u.host
		}
	}
	return ""
}

func validaEstrito(raw string) string {
	u, err := urlParse(raw)
	if err != nil {
		return "URL inválida"
	}
	if u.esquema != "http" && u.esquema != "https" {
		return "esquema não permitido: " + u.esquema
	}
	if u.host == "" {
		return "URL sem host"
	}
	ip := net.ParseIP(strings.Trim(u.host, "[]"))
	if ip == nil {
		return "host não resolve: " + u.host
	}
	if internoTeste(ip) {
		return "destino interno não permitido: " + ip.String()
	}
	return ""
}

func internoTeste(ip net.IP) bool {
	if ip.String() == oColetorPublico {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
}

func (s *saas) entregar(raw string) {
	cli := s.cliente()
	req, err := http.NewRequest("GET", raw, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", "saas-fetcher/1.0 (teste)")
	resp, err := cli.Do(req)
	if err != nil {
		return
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	s.mu.Lock()
	s.entregas = append(s.entregas, raw)
	s.mu.Unlock()
}

func (s *saas) cliente() *http.Client {
	tr := &http.Transport{DisableKeepAlives: true, DialContext: dialAton}
	c := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	if s.corrigido {
		tr.DialContext = dialAtonChecado
		c.CheckRedirect = func(*http.Request, []*http.Request) error {
			return errors.New("redirect recusado: o destino não foi revalidado")
		}
	}
	return c
}

func dialAton(ctx context.Context, rede, addr string) (net.Conn, error) {
	host, porta, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ip := aton(host)
	if ip == nil {
		return nil, fmt.Errorf("teste hermético: %q não é literal e não há DNS aqui", host)
	}
	d := &net.Dialer{Timeout: 2 * time.Second}
	return d.DialContext(ctx, rede, net.JoinHostPort(ip.String(), porta))
}

func dialAtonChecado(ctx context.Context, rede, addr string) (net.Conn, error) {
	host, porta, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ip := aton(host)
	if ip == nil {
		return nil, fmt.Errorf("teste hermético: %q não é literal e não há DNS aqui", host)
	}
	if internoTeste(ip) {
		return nil, errors.New("conexão recusada na hora do uso: destino interno " + ip.String())
	}
	d := &net.Dialer{Timeout: 2 * time.Second}
	return d.DialContext(ctx, rede, net.JoinHostPort(ip.String(), porta))
}

func aton(host string) net.IP {
	h := strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if ip := net.ParseIP(h); ip != nil {
		return ip
	}
	partes := strings.Split(h, ".")
	if len(partes) == 0 || len(partes) > 4 {
		return nil
	}
	vals := make([]uint64, 0, 4)
	for _, p := range partes {
		v, ok := numAton(p)
		if !ok {
			return nil
		}
		vals = append(vals, v)
	}
	var u uint64
	switch len(vals) {
	case 1:
		u = vals[0]
	case 2:
		if vals[0] > 0xff || vals[1] > 0xffffff {
			return nil
		}
		u = vals[0]<<24 | vals[1]
	case 3:
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
			return nil
		}
		u = vals[0]<<24 | vals[1]<<16 | vals[2]
	case 4:
		for _, v := range vals {
			if v > 0xff {
				return nil
			}
		}
		u = vals[0]<<24 | vals[1]<<16 | vals[2]<<8 | vals[3]
	}
	if u > 0xffffffff {
		return nil
	}
	return net.IPv4(byte(u>>24), byte(u>>16), byte(u>>8), byte(u))
}

func numAton(s string) (uint64, bool) {
	if s == "" {
		return 0, false
	}
	base := 10
	switch {
	case strings.HasPrefix(s, "0x"), strings.HasPrefix(s, "0X"):
		base, s = 16, s[2:]
	case len(s) > 1 && s[0] == '0':
		base, s = 8, s[1:]
	}
	if s == "" {
		return 0, true
	}
	v, err := strconv.ParseUint(s, base, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

type urlPartes struct{ esquema, host string }

func urlParse(raw string) (urlPartes, error) {
	d, err := parseDestino(raw)
	if err != nil {
		return urlPartes{}, err
	}
	return urlPartes{esquema: d.Scheme, host: strings.Trim(d.Host, "[]")}, nil
}

func portaLivre(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return p
}

type coletaAchados struct {
	mu     sync.Mutex
	ftypes []string
	sevs   map[string]string
}

func (c *coletaAchados) registrar(ftype, sev, _ string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ftypes = append(c.ftypes, ftype)
	if c.sevs == nil {
		c.sevs = map[string]string{}
	}
	if c.sevs[ftype] != "high" {
		c.sevs[ftype] = sev
	}
}

func (c *coletaAchados) tem(ftype string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, f := range c.ftypes {
		if f == ftype {
			return true
		}
	}
	return false
}

func (c *coletaAchados) bypass() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, f := range c.ftypes {
		if !ftypeControle[f] {
			out = append(out, f)
		}
	}
	return out
}

func rodarContra(t *testing.T, corrigido bool) *coletaAchados {
	t.Helper()

	interno := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "servico interno\ncaminho: %s\n", r.URL.RequestURI())
	}))
	defer interno.Close()

	s := &saas{t: t, corrigido: corrigido, interno: interno.URL}
	api := httptest.NewServer(http.HandlerFunc(s.handler))
	defer api.Close()

	porta := portaLivre(t)
	o := &opcoes{
		url:       api.URL + "/v1/webhooks",
		metodo:    "POST",
		corpo:     `{"name":"t","endpoint":"http://exemplo.invalid/"}`,
		inj:       listaFlag{"json:endpoint"},
		alvo:      interno.URL + "/",
		embutido:  true,
		redir:     true,
		redirPort: porta,
		redirBase: "http://" + oColetorPublico + ":" + strconv.Itoa(porta),
		dnsSufixo: "nip.io",
		espera:    2 * time.Second,
		drain:     time.Second,
		rate:      20,
		conc:      4,
		timeout:   5 * time.Second,
		rep:       11,
	}
	o.cabec = listaFlag{"Content-Type: application/json"}

	base, err := montarBase(o)
	if err != nil {
		t.Fatalf("montarBase: %v", err)
	}

	col := &coletaAchados{}
	aoAchar = col.registrar
	defer func() { aoAchar = nil }()

	if err := rodar(o, base, time.Now()); err != nil {
		t.Fatalf("a corrida parou: %v", err)
	}
	return col
}

func TestVulneravelAcha(t *testing.T) {
	col := rodarContra(t, false)

	if !col.tem("ssrf-egress-confirmado") {
		t.Fatalf("C2 não fechou: sem canal de entrega comprovado o resto do teste é vazio (achados: %v)", col.ftypes)
	}
	if !col.tem("ssrf-filtro-furado") {
		t.Fatalf("esperava bypass de família contra o validador de blacklist; veio %v", col.ftypes)
	}
	if col.sevs["ssrf-filtro-furado"] != "high" {
		t.Fatalf("bypass sem hit correlacionado não é high; sev=%q — a metade da ENTREGA não foi provada",
			col.sevs["ssrf-filtro-furado"])
	}
	if !col.tem("ssrf-redirect-nao-revalidado") {
		t.Fatalf("o entregador segue 302 e mesmo assim não saiu o achado de redirect; veio %v", col.ftypes)
	}
	if len(col.bypass()) == 0 {
		t.Fatal("nenhum achado de defeito contra o alvo vulnerável")
	}
}

func TestCorrigidoNaoAcha(t *testing.T) {
	col := rodarContra(t, true)

	if !col.tem("ssrf-egress-confirmado") {
		t.Fatalf("C2 não fechou contra o corrigido: o silêncio seria falta de medição, não segurança (achados: %v)", col.ftypes)
	}
	for _, ruim := range []string{
		"ssrf-filtro-furado",
		"ssrf-redirect-nao-revalidado",
		"ssrf-sem-filtro",
		"ssrf-rebind-aceito",
		"ssrf-porta-interna",
	} {
		if col.tem(ruim) {
			t.Fatalf("FALSO POSITIVO: %s contra o endpoint corrigido (achados: %v)", ruim, col.ftypes)
		}
	}
	if b := col.bypass(); len(b) != 0 {
		t.Fatalf("FALSO POSITIVO: %d achado(s) de defeito contra o endpoint corrigido: %v", len(b), b)
	}
}

func TestSemFiltroNaoViraQuarentaBypasses(t *testing.T) {
	interno := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer interno.Close()

	s := &saas{t: t}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var corpo struct {
			Endpoint string `json:"endpoint"`
		}
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		json.Unmarshal(b, &corpo)
		go s.entregar(corpo.Endpoint)
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"id":"wh_1"}`)
	}))
	defer api.Close()

	porta := portaLivre(t)
	o := &opcoes{
		url:       api.URL + "/v1/webhooks",
		metodo:    "POST",
		corpo:     `{"name":"t","endpoint":"http://exemplo.invalid/"}`,
		inj:       listaFlag{"json:endpoint"},
		alvo:      interno.URL + "/",
		embutido:  true,
		redirPort: porta,
		redirBase: "http://" + oColetorPublico + ":" + strconv.Itoa(porta),
		dnsSufixo: "nip.io",
		espera:    time.Second,
		drain:     0,
		rate:      20,
		conc:      2,
		timeout:   5 * time.Second,
		rep:       11,
	}
	o.cabec = listaFlag{"Content-Type: application/json"}
	base, err := montarBase(o)
	if err != nil {
		t.Fatal(err)
	}
	col := &coletaAchados{}
	aoAchar = col.registrar
	defer func() { aoAchar = nil }()
	if err := rodar(o, base, time.Now()); err != nil {
		t.Fatalf("a corrida parou: %v", err)
	}
	if !col.tem("ssrf-sem-filtro") {
		t.Fatalf("literal interno aceito tinha de virar ssrf-sem-filtro; veio %v", col.ftypes)
	}
	if col.tem("ssrf-filtro-furado") {
		t.Fatal("não existe bypass onde não existe filtro: a matriz devia ter sido abortada")
	}
}

func TestSemColetorPara(t *testing.T) {
	interno := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer interno.Close()
	o := &opcoes{
		url:     "http://127.0.0.1:1/x",
		inj:     listaFlag{"query:src"},
		alvo:    interno.URL + "/",
		oob:     "http://" + oColetorPublico + ":9",
		espera:  time.Second,
		rate:    20,
		conc:    1,
		timeout: time.Second,
	}
	base := &Req{Method: "GET", Scheme: "http", Host: "127.0.0.1:1", Path: "/x?src=1", Proto: "HTTP/1.1"}
	err := rodar(o, base, time.Now())
	if err == nil || !strings.Contains(err.Error(), "SEM PROVA POSSÍVEL") {
		t.Fatalf("esperava a parada por falta de fonte de hits, veio: %v", err)
	}
}

func TestFreioRecusaAlvoPublico(t *testing.T) {
	casos := []struct {
		host string
		ok   bool
	}{
		{"127.0.0.1", true},
		{"10.1.2.3", true},
		{"192.168.0.7", true},
		{"169.254.169.254", true},
		{"100.64.3.9", true},
		{"metadata.google.internal", true},
		{"api.svc.cluster.local", true},
		{"127-0-0-1.nip.io", true},
		{"8.8.8.8", false},
		{"exemplo.com.br", false},
		{"1.1.1.1", false},
	}
	for _, c := range casos {
		ok, motivo := hostPermitido(c.host, nil)
		if ok != c.ok {
			t.Fatalf("hostPermitido(%q) = %v (%s), esperava %v", c.host, ok, motivo, c.ok)
		}
		if !ok && motivo == "" {
			t.Fatalf("recusa de %q sem motivo impresso", c.host)
		}
	}
	for _, h := range []string{"2130706433", "0x7f000001", "0177.0.0.01", "127.1", "127.0.1"} {
		if ok, motivo := hostPermitido(h, nil); !ok {
			t.Fatalf("o freio recusou a escrita que a ferramenta gera (%s): %s", h, motivo)
		}
	}
	if ok, _ := hostPermitido("134744072", nil); ok {
		t.Fatal("8.8.8.8 em decimal passou pelo freio")
	}

	if ok, _ := hostPermitido("198.51.100.7", []string{"198.51.100.7:8000", "198.51.100.7"}); !ok {
		t.Fatal("o endereço declarado em -oob tinha de ser aceito")
	}
}

func TestFreioCaminhoDeSegredo(t *testing.T) {
	segredo := []string{
		"/latest/meta-data/iam/security-credentials/",
		"/computeMetadata/v1/instance/service-accounts/default/token",
		"/v1/credentials",
	}
	for _, p := range segredo {
		if !caminhoDeSegredo(p) {
			t.Fatalf("%q tinha de ser barrado no -bounty", p)
		}
	}
	for _, p := range []string{"/latest/meta-data/", "/", "/api/v1/status"} {
		if caminhoDeSegredo(p) {
			t.Fatalf("%q não é caminho de credencial e foi barrado", p)
		}
	}
}

func TestTetoDeRate(t *testing.T) {
	if tetoRate != 20 {
		t.Fatalf("teto de rate mudou para %v", tetoRate)
	}
	l := novoLimitador(tetoRate)
	if l.gap < 50*time.Millisecond {
		t.Fatalf("gap de %v é mais rápido que 20 req/s", l.gap)
	}
}

func TestEscritasDeIPv4(t *testing.T) {
	d, err := parseDestino("http://127.0.0.1:8080/x?a=1")
	if err != nil {
		t.Fatal(err)
	}
	if !d.EhIP || d.Host != "127.0.0.1" || d.Porta != "8080" || d.Path != "/x?a=1" {
		t.Fatalf("parseDestino: %+v", d)
	}
	casos := map[string]string{
		v4Decimal(d.V4):      "2130706433",
		v4Octal(d.V4):        "0177.0.0.01",
		v4HexInteiro(d.V4):   "0x7f000001",
		v4HexOctetos(d.V4):   "0x7f.0x00.0x00.0x01",
		v4Curto3(d.V4):       "127.0.1",
		v4Curto2(d.V4):       "127.1",
		v4Tracejado(d.V4):    "127-0-0-1",
		v4Mapeado(d.V4):      "[::ffff:127.0.0.1]",
		v4MapeadoHex(d.V4):   "[::ffff:7f00:0001]",
		v4MapeadoLongo(d.V4): "[0:0:0:0:0:ffff:7f00:0001]",
	}
	for got, want := range casos {
		if got != want {
			t.Fatalf("escrita: %q != %q", got, want)
		}
	}
	for _, got := range []string{
		v4Decimal(d.V4), v4Octal(d.V4), v4HexInteiro(d.V4), v4HexOctetos(d.V4),
		v4Curto3(d.V4), v4Curto2(d.V4), v4Mapeado(d.V4), v4MapeadoHex(d.V4),
		v4MapeadoLongo(d.V4), v4Pontilhado(d.V4),
	} {
		ip := aton(got)
		if ip == nil || !ip.Equal(net.IPv4(127, 0, 0, 1)) {
			t.Fatalf("%q não volta a 127.0.0.1 no inet_aton (veio %v)", got, ip)
		}
	}
	if aton(v4Tracejado(d.V4)) != nil {
		t.Fatal("a forma tracejada não é inet_aton — ela depende de resolvedor (nip.io)")
	}
}

func TestUnicodeVolta(t *testing.T) {
	if got := unicodeCirculado("127.0.0.1"); got != "①②⑦.⓪.⓪.①" {
		t.Fatalf("circulado: %q", got)
	}
	if got := unicodeLargo("127.0.0.1"); got != "１２７．０．０．１" {
		t.Fatalf("largura total: %q", got)
	}
}

func TestNonceSobreviveATodasAsFamilias(t *testing.T) {
	dest, _ := parseDestino("http://127.0.0.1:8081/")
	col, _ := parseDestino("http://127.7.7.7:9010")
	g := &gerador{dest: dest, coletor: col, permitido: "api.alvo.com",
		dnsSufixo: "nip.io", redirBase: "http://127.7.7.7:9010", rebindSuf: "rb.exemplo.com"}
	vistos := 0
	for _, fam := range famOrdem {
		cs, motivo := g.gerar(fam)
		if motivo != "" {
			t.Fatalf("família %s pulada com tudo configurado: %s", fam, motivo)
		}
		if len(cs) == 0 {
			t.Fatalf("família %s não gerou candidato", fam)
		}
		for _, c := range cs {
			if !nonceUnico(c) {
				t.Fatalf("família %s destruiu o próprio nonce: %q (nonce %s)", fam, c.URL, c.Nonce)
			}
			if got := correlacionar("GET "+c.URL+" HTTP/1.1", "", nil); got != c.Nonce {
				t.Fatalf("família %s: correlacionar devolveu %q, esperava %s", fam, got, c.Nonce)
			}
			vistos++
		}
	}
	if vistos < 30 {
		t.Fatalf("só %d candidatos em 17 famílias — alguma família emudeceu", vistos)
	}
}

func TestFamiliaPuladaDizPorQue(t *testing.T) {
	dest, _ := parseDestino("http://alvo.internal/")
	col, _ := parseDestino("http://127.7.7.7:9010")
	g := &gerador{dest: dest, coletor: col, dnsSufixo: "nip.io"}
	for _, fam := range []string{"dec", "oct", "hex", "curto", "v6map", "v6alt", "unicode", "dns"} {
		cs, motivo := g.gerar(fam)
		if motivo == "" || len(cs) > 0 {
			t.Fatalf("família %s devia ser pulada com alvo por NOME (motivo=%q, %d candidatos)", fam, motivo, len(cs))
		}
	}
	for _, fam := range []string{"userinfo", "sufixo"} {
		if _, motivo := g.gerar(fam); motivo != "sem -permitido" {
			t.Fatalf("família %s sem -permitido: motivo %q", fam, motivo)
		}
	}
	if _, motivo := g.gerar("rebind"); motivo != "sem -rebind" {
		t.Fatalf("rebind sem zona: motivo %q", motivo)
	}
}

func TestCorrelacionarAchaNonceForaDoPath(t *testing.T) {
	n := "u1234abcd"
	if got := correlacionar("GET / HTTP/1.1", n+".rb.exemplo.com", nil); got != n {
		t.Fatalf("Host: %q", got)
	}
	if got := correlacionar("GET /crlf HTTP/1.1", "coletor", map[string]string{"X-Urlbend": "nonce-" + n}); got != n {
		t.Fatalf("header: %q", got)
	}
	if got := correlacionar("GET /nada HTTP/1.1", "coletor", nil); got != "" {
		t.Fatalf("hit sem nonce não pode ser correlacionado: %q", got)
	}
}

func TestTabelaVerdadeDoC3(t *testing.T) {
	casos := []struct {
		inv, pub, nip bool
		classe        string
	}{
		{true, true, true, "literal"},
		{true, true, false, "resolve-dns"},
		{false, true, false, "resolve-dns-estrito"},
		{false, false, false, "allowlist"},
		{true, false, true, "allowlist"},
	}
	for _, c := range casos {
		if got := classificar(c.inv, c.pub, c.nip); got != c.classe {
			t.Fatalf("classificar(%v,%v,%v) = %q, esperava %q", c.inv, c.pub, c.nip, got, c.classe)
		}
	}
}

func TestFilaDaClasseReordena(t *testing.T) {
	disp := []string{"dec", "redirect", "sufixo"}
	if got := filaDaClasse("literal", disp); got[0] != "dec" {
		t.Fatalf("classe literal devia começar por dec: %v", got)
	}
	if got := filaDaClasse("allowlist", disp); got[0] != "sufixo" {
		t.Fatalf("classe allowlist devia começar por sufixo: %v", got)
	}
	if got := filaDaClasse("resolve-dns", disp); got[0] != "redirect" {
		t.Fatalf("classe resolve-dns devia começar por redirect: %v", got)
	}
	if got := filaDaClasse("classe-que-não-existe", disp); len(got) != 3 {
		t.Fatalf("classe desconhecida não pode perder família: %v", got)
	}
}

func TestOraculoDeTempoParaSemSeparacao(t *testing.T) {
	a := &amostra{Porta: 22, Ms: []float64{10, 11, 12, 13, 14}}
	b := &amostra{Porta: 49999, Ms: []float64{11, 12, 13, 14, 15}}
	a.calcular()
	b.calcular()
	if !sobrepoe(a, b) {
		t.Fatal("IQRs sobrepostos não foram detectados — a ferramenta seguiria medindo ruído")
	}
	c := &amostra{Porta: 49999, Ms: []float64{300, 310, 320, 330, 340}}
	c.calcular()
	if sobrepoe(a, c) {
		t.Fatal("IQRs bem separados foram dados como sobrepostos")
	}
}

func TestPrepararCegoExigeParDeControle(t *testing.T) {
	d, _ := parseDestino("http://127.0.0.1:80/")
	o := &opcoes{cego: true, rep: 11, portasStr: "22,80"}
	if err := prepararCego(o, d, "PORT"); err == nil || !strings.Contains(err.Error(), "-pares") {
		t.Fatalf("sem -pares o modo cego tinha de parar: %v", err)
	}
	o.pares = "8081,49999"
	o.rep = 3
	if err := prepararCego(o, d, "PORT"); err == nil || !strings.Contains(err.Error(), "-rep") {
		t.Fatalf("-rep 3 é pouco para IQR e tinha de parar: %v", err)
	}
	o.rep = 11
	o.portas = nil
	if err := prepararCego(o, d, "PORT"); err != nil {
		t.Fatalf("par de controle válido: %v", err)
	}
	if o.ancora != 8081 || o.fechada != 49999 || len(o.portas) != 2 {
		t.Fatalf("par mal lido: %d %d %v", o.ancora, o.fechada, o.portas)
	}
}

func TestInjetarNosCincoPontos(t *testing.T) {
	base := &Req{Method: "POST", Scheme: "https", Host: "alvo.com", Path: "/api?src=x",
		Headers: []hdr{{"Content-Type", "application/json"}}, Body: []byte(`{"cfg":{"url":"z"},"n":1}`)}
	r, err := injetar(base, "json:cfg.url", "http://127.0.0.1/a")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(r.Body), `"url":"http://127.0.0.1/a"`) {
		t.Fatalf("json aninhado: %s", r.Body)
	}
	if !strings.Contains(string(r.Body), `"n":1`) {
		t.Fatalf("injeção destruiu o resto do corpo: %s", r.Body)
	}
	if string(base.Body) != `{"cfg":{"url":"z"},"n":1}` {
		t.Fatalf("a base foi mutada: %s", base.Body)
	}
	if r, err = injetar(base, "query:src", "http://127.0.0.1/a"); err != nil ||
		!strings.Contains(r.Path, "src=http%3A%2F%2F127.0.0.1%2Fa") {
		t.Fatalf("query: %v %q", err, r.Path)
	}
	if r, err = injetar(base, "header:X-Src", "http://127.0.0.1/a"); err != nil ||
		r.get("X-Src") != "http://127.0.0.1/a" {
		t.Fatalf("header: %v", err)
	}
	if _, err = injetar(base, "body:NÃO-EXISTE", "x"); err == nil {
		t.Fatal("marcador ausente no corpo tinha de dar erro")
	}
	if _, err = injetar(base, "porcaria", "x"); err == nil {
		t.Fatal("ponto sem ':' tinha de dar erro")
	}
}

func TestListarPontos(t *testing.T) {
	r, err := parseEntrada([]byte("POST /v1/webhooks?tenant=7 HTTP/1.1\r\n" +
		"Host: alvo.com\r\n" +
		"Content-Type: application/json\r\n" +
		"X-Trace: 1\r\n" +
		"\r\n" +
		`{"name":"x","config":{"endpoint":"http://a"}}`))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(pontosPossiveis(r), " ")
	for _, want := range []string{"query:tenant", "json:name", "json:config.endpoint", "header:X-Trace"} {
		if !strings.Contains(got, want) {
			t.Fatalf("faltou %s em %q", want, got)
		}
	}
	if strings.Contains(got, "header:Content-Type") {
		t.Fatalf("Content-Type não é ponto de injeção de URL: %q", got)
	}
}

func TestFatoParaOMotor(t *testing.T) {
	dest, _ := parseDestino("http://127.0.0.1:8081/latest/meta-data/")
	c := &corrida{ponto: "query:src", ger: &gerador{dest: dest}}
	base := &Req{Method: "GET", Scheme: "https", Host: "alvo.com", Path: "/api/preview?src=x"}
	venc := Resultado{Cand: Candidato{URL: "http://2130706433:8081/?u1234abcd"}}
	u, ok := c.candidatoParaMotor(base, venc)
	if !ok {
		t.Fatal("GET com query:src tinha de produzir o fato para o motor")
	}
	if !strings.Contains(u, "PORT") {
		t.Fatalf("a URL do fato precisa do marcador PORT: %q", u)
	}
	if !strings.HasPrefix(u, "https://alvo.com/api/preview?src=") {
		t.Fatalf("o fato não reproduz a requisição do alvo: %q", u)
	}
	if !strings.Contains(u, "2130706433") {
		t.Fatalf("o fato perdeu a escrita vencedora: %q", u)
	}

	post := &Req{Method: "POST", Scheme: "https", Host: "alvo.com", Path: "/v1/webhooks",
		Body: []byte(`{"endpoint":"x"}`)}
	c2 := &corrida{ponto: "json:endpoint", ger: &gerador{dest: dest}}
	if _, ok := c2.candidatoParaMotor(post, venc); ok {
		t.Fatal("POST com json: não pode virar fato para uma regra que só repassa -u")
	}
}

func TestComPORTPreservaCaminho(t *testing.T) {
	dest, _ := parseDestino("http://127.0.0.1:8081/latest/meta-data/?x=1")
	got := comPORT("http://0x7f000001:8081/latest/meta-data/?u1234abcd", dest)
	if got != "http://0x7f000001:PORT/latest/meta-data/" {
		t.Fatalf("dec: %q", got)
	}
	got = comPORT("http://127.0.0.1:9081/u1234abcd/.lab-ok.test", dest)
	if got != "http://127.0.0.1:PORT/x/.lab-ok.test" {
		t.Fatalf("sufixo: %q — o comando pronto perdeu o próprio bypass", got)
	}
	if got = comPORT("http://2130706433:8081", dest); got != "http://2130706433:PORT/latest/meta-data/" {
		t.Fatalf("sem caminho: %q", got)
	}
}

func TestLerHitDoOobcatchNDJSON(t *testing.T) {
	dir := t.TempDir()
	arq := dir + "/oob.ndjson"
	linha := `{"seq":3,"time":"2026-08-25T12:00:00Z","remote":"203.0.113.9:5511","method":"GET",` +
		`"path":"/dec/u9f8e7d6c","query":"","proto":"HTTP/1.1","host":"127.7.7.7:9010",` +
		`"user_agent":"lab-fetcher/1.0","headers":{"Accept":"*/*"}}`
	if err := writeFile(arq, linha+"\n"); err != nil {
		t.Fatal(err)
	}
	f, err := abrirFonte(arq)
	if err != nil {
		t.Fatal(err)
	}
	hs := f.novos()
	if len(hs) != 1 {
		t.Fatalf("esperava 1 hit, veio %d", len(hs))
	}
	if hs[0].Nonce != "u9f8e7d6c" || hs[0].SrcIP != "203.0.113.9" || hs[0].Hop != "direto" {
		t.Fatalf("hit: %+v", hs[0])
	}
	if again := f.novos(); len(again) != 0 {
		t.Fatalf("hit entregue duas vezes: %d", len(again))
	}
}

func TestLerHitDoOobcatchDiretorio(t *testing.T) {
	dir := t.TempDir()
	conteudo := "GET /h2/uaabbccdd HTTP/1.1\n" +
		"Host: 127.7.7.7:9010\n" +
		"Remote: 10.0.0.5:4242\n" +
		"Time: 2026-08-25T12:00:00Z\n" +
		"\n" +
		"User-Agent: lab-fetcher/1.0\n" +
		"Accept: */*\n"
	if err := writeFile(dir+"/0001.txt", conteudo); err != nil {
		t.Fatal(err)
	}
	f, err := abrirFonte(dir)
	if err != nil {
		t.Fatal(err)
	}
	hs := f.novos()
	if len(hs) != 1 || hs[0].Nonce != "uaabbccdd" || hs[0].Hop != "h2" || hs[0].SrcIP != "10.0.0.5" {
		t.Fatalf("hit do diretório: %+v", hs)
	}
	if hs[0].UA != "lab-fetcher/1.0" {
		t.Fatalf("perdeu o User-Agent: %+v", hs[0])
	}
}

func TestRedirecionadorNaoAmplifica(t *testing.T) {
	s, err := novoServidorProva("127.0.0.1:0", "", "http://127.0.0.1:9/final", false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.fechar()
	cli := &http.Client{Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	base := "http://" + s.endereco()
	n := "u0011eeff"
	var status []int
	for i := 0; i < 4; i++ {
		resp, err := cli.Get(base + "/h1/" + n)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		status = append(status, resp.StatusCode)
	}
	if status[0] != 302 || status[1] != 302 {
		t.Fatalf("os dois primeiros hops tinham de ser 302: %v", status)
	}
	if status[2] == 302 || status[3] == 302 {
		t.Fatalf("o contador de hops não segurou: %v — isso é um refletor, não uma prova", status)
	}
	hs := s.novos()
	if len(hs) != 4 {
		t.Fatalf("o coletor perdeu hit: %d de 4", len(hs))
	}
	for _, h := range hs {
		if h.Nonce != n || h.Hop != "h1" {
			t.Fatalf("hit mal lido: %+v", h)
		}
	}
}

func writeFile(caminho, conteudo string) error {
	f, err := os.Create(caminho)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(conteudo)
	return err
}
