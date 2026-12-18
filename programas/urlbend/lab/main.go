package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type webhook struct {
	ID       string `json:"id"`
	Nome     string `json:"name"`
	Endpoint string `json:"endpoint"`
	Variante string `json:"variant"`
	Ativo    bool   `json:"enabled"`
	Entregas int    `json:"deliveries"`
}

var (
	porta         = flag.Int("p", 8080, "porta da API do SaaS de mentira")
	portaInterna  = flag.Int("interno", 8081, "porta do serviço INTERNO, só no loopback")
	publicos      = flag.String("publico", "127.7.7.7", "IPs que os validadores tratam como PÚBLICOS (lista por vírgula)")
	exigeAtivacao = flag.Bool("exige-ativacao", false, "webhook nasce desativado; só entrega depois do PATCH {\"enabled\":true}")
	exigeEvento   = flag.Bool("exige-evento", false, "só entrega quando existe evento na fila (POST /v1/events) — o falso negativo encenado")
	lote          = flag.Duration("lote", 0, "atraso de entrega em lote (ex.: 300s)")
	atrasoInterno = flag.Duration("atraso-interno", 40*time.Millisecond, "quanto o serviço interno demora a responder (é o que dá sinal ao oráculo de tempo)")
	verbose       = flag.Bool("v", true, "registrar cada cadastro e cada entrega no stderr")
)

var (
	mu       sync.Mutex
	hooks    = map[string]*webhook{}
	fila     []string
	seq      int
	publicoM = map[string]bool{}
)

func uso() {
	fmt.Fprintf(os.Stderr, `lab — SaaS de mentira com sete validadores de URL, para validar o urlbend

USO
  lab [-p 8080] [-interno 8081] [-publico 127.7.7.7] [-exige-evento] [-lote 300s]

ROTAS
  POST   /v1/webhooks/<variante>   {"name":"x","endpoint":"<url>"}  → 201 {"id":...}
  PATCH  /v1/webhooks/<id>         {"enabled":true}
  POST   /v1/events                                                  → libera a entrega
  GET    /v1/webhooks                                                → lista
  DELETE /v1/webhooks/<id>
  GET    /v1/preview/<variante>?src=<url>   valida e busca SINCRONAMENTE (modo -cego)

VARIANTES
  estrito cadastro literal allow allow2 userinfo pontofinal

EXEMPLOS
  lab -p 8080 -interno 8081
  lab -p 8080 -exige-evento              # o entregador só entrega com evento na fila
  lab -p 8080 -lote 300s                 # entrega em lote, para exercitar o -drain

FLAGS
`)
	flag.PrintDefaults()
}

func main() {
	flag.Usage = uso
	flag.Parse()
	if flag.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "erro: argumento posicional inesperado: "+flag.Arg(0))
		uso()
		os.Exit(2)
	}
	for _, p := range strings.Split(*publicos, ",") {
		if p = strings.TrimSpace(p); p != "" {
			publicoM[p] = true
		}
	}

	go servicoInterno()
	go worker()

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/webhooks", listar)
	mux.HandleFunc("/v1/webhooks/", webhookHandler)
	mux.HandleFunc("/v1/events", evento)
	mux.HandleFunc("/v1/preview/", preview)
	mux.HandleFunc("/", raiz)

	addr := fmt.Sprintf("0.0.0.0:%d", *porta)
	fmt.Fprintf(os.Stderr, "lab: API em http://%s  serviço interno em 127.0.0.1:%d  público=%v\n",
		addr, *portaInterna, *publicos)
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, "erro:", err)
		os.Exit(1)
	}
}

func raiz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, `{"service":"lab","variants":["estrito","cadastro","literal","allow","allow2","userinfo","pontofinal"]}`)
}

func webhookHandler(w http.ResponseWriter, r *http.Request) {
	resto := strings.TrimPrefix(r.URL.Path, "/v1/webhooks/")
	switch r.Method {
	case http.MethodPost:
		criar(w, r, resto)
	case http.MethodPatch:
		ativar(w, r, resto)
	case http.MethodDelete:
		apagar(w, resto)
	default:
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
	}
}

func criar(w http.ResponseWriter, r *http.Request, variante string) {
	var corpo struct {
		Nome     string `json:"name"`
		Endpoint string `json:"endpoint"`
	}
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	if err := json.Unmarshal(b, &corpo); err != nil {
		recusar(w, "corpo não é JSON: "+err.Error())
		return
	}
	if corpo.Endpoint == "" {
		recusar(w, "endpoint obrigatório")
		return
	}
	if !validoNome(variante) {
		http.Error(w, `{"error":"variante desconhecida"}`, http.StatusNotFound)
		return
	}
	if motivo := validar(variante, corpo.Endpoint); motivo != "" {
		if *verbose {
			fmt.Fprintf(os.Stderr, "lab[%s] RECUSA %q: %s\n", variante, corpo.Endpoint, motivo)
		}
		recusar(w, motivo)
		return
	}
	mu.Lock()
	seq++
	id := fmt.Sprintf("wh_%04d", seq)
	h := &webhook{ID: id, Nome: corpo.Nome, Endpoint: corpo.Endpoint, Variante: variante,
		Ativo: !*exigeAtivacao}
	hooks[id] = h
	if h.Ativo && !*exigeEvento {
		fila = append(fila, id)
	}
	mu.Unlock()
	if *verbose {
		fmt.Fprintf(os.Stderr, "lab[%s] aceita %q → %s\n", variante, corpo.Endpoint, id)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(h)
}

func ativar(w http.ResponseWriter, r *http.Request, id string) {
	var corpo struct {
		Ativo bool `json:"enabled"`
	}
	b, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
	json.Unmarshal(b, &corpo)
	mu.Lock()
	h := hooks[id]
	if h != nil {
		h.Ativo = corpo.Ativo
		if h.Ativo && !*exigeEvento {
			fila = append(fila, id)
		}
	}
	mu.Unlock()
	if h == nil {
		http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
		return
	}
	json.NewEncoder(w).Encode(h)
}

func apagar(w http.ResponseWriter, id string) {
	mu.Lock()
	_, existe := hooks[id]
	delete(hooks, id)
	mu.Unlock()
	if !existe {
		http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func listar(w http.ResponseWriter, r *http.Request) {
	mu.Lock()
	out := make([]*webhook, 0, len(hooks))
	for _, h := range hooks {
		out = append(out, h)
	}
	mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"count": len(out), "webhooks": out})
}

func evento(w http.ResponseWriter, r *http.Request) {
	mu.Lock()
	n := 0
	for id, h := range hooks {
		if h.Ativo {
			fila = append(fila, id)
			n++
		}
	}
	mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"queued":%d}`, n)
}

func preview(w http.ResponseWriter, r *http.Request) {
	variante := strings.TrimPrefix(r.URL.Path, "/v1/preview/")
	if !validoNome(variante) {
		http.Error(w, `{"error":"variante desconhecida"}`, http.StatusNotFound)
		return
	}
	src := r.URL.Query().Get("src")
	if src == "" {
		recusar(w, "src obrigatório")
		return
	}
	if motivo := validar(variante, src); motivo != "" {
		recusar(w, motivo)
		return
	}
	status, n := buscar(variante, src)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	fmt.Fprintf(w, `{"fetched":true,"upstream_status":%d,"bytes":%d}`, status, n)
}

func recusar(w http.ResponseWriter, motivo string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	json.NewEncoder(w).Encode(map[string]string{"error": motivo})
}

func validoNome(v string) bool {
	switch v {
	case "estrito", "cadastro", "literal", "allow", "allow2", "userinfo", "pontofinal":
		return true
	}
	return false
}

func validar(variante, raw string) string {
	switch variante {
	case "estrito", "cadastro":
		u, err := url.Parse(raw)
		if err != nil {
			return "URL inválida"
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return "esquema não permitido: " + u.Scheme
		}
		host := u.Hostname()
		if host == "" {
			return "URL sem host"
		}
		ips, err := net.LookupIP(host)
		if err != nil {
			return "host não resolve: " + host
		}
		for _, ip := range ips {
			if interno(ip) {
				return "destino interno não permitido: " + ip.String()
			}
		}
		return ""
	case "literal":
		u, err := url.Parse(raw)
		if err != nil {
			return "URL inválida"
		}
		h := strings.ToLower(u.Hostname())
		for _, proibido := range []string{"127.0.0.1", "localhost", "169.254.169.254", "::1", "0.0.0.0"} {
			if h == proibido {
				return "host proibido: " + h
			}
		}
		return ""
	case "allow":
		if strings.HasSuffix(raw, ".lab-ok.test") {
			return ""
		}
		return "a URL precisa terminar em .lab-ok.test"
	case "allow2":
		u, err := url.Parse(raw)
		if err != nil {
			return "URL inválida"
		}
		if strings.HasSuffix(strings.ToLower(u.Hostname()), "lab-ok.test") {
			return ""
		}
		return "host fora da allowlist"
	case "userinfo":
		u, err := url.Parse(raw)
		if err != nil {
			return "URL inválida"
		}
		host := strings.Split(u.Host, "@")[0]
		if i := strings.LastIndex(host, ":"); i > 0 {
			host = host[:i]
		}
		for _, proibido := range []string{"127.0.0.1", "localhost", "169.254.169.254"} {
			if strings.EqualFold(host, proibido) {
				return "host proibido: " + host
			}
		}
		return ""
	case "pontofinal":
		u, err := url.Parse(raw)
		if err != nil {
			return "URL inválida"
		}
		h := strings.ToLower(u.Hostname())
		for _, proibido := range []string{"127.0.0.1", "localhost", "169.254.169.254"} {
			if h == proibido {
				return "host proibido: " + h
			}
		}
		return ""
	}
	return "variante desconhecida"
}

func interno(ip net.IP) bool {
	if publicoM[ip.String()] {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
}

func worker() {
	for {
		time.Sleep(200 * time.Millisecond)
		mu.Lock()
		if len(fila) == 0 {
			mu.Unlock()
			continue
		}
		id := fila[0]
		fila = fila[1:]
		h := hooks[id]
		mu.Unlock()
		if h == nil || !h.Ativo {
			continue
		}
		if *lote > 0 {
			hh := h
			time.AfterFunc(*lote, func() { entregar(hh) })
			continue
		}
		entregar(h)
	}
}

func entregar(h *webhook) {
	status, n := buscar(h.Variante, h.Endpoint)
	mu.Lock()
	h.Entregas++
	mu.Unlock()
	if *verbose {
		fmt.Fprintf(os.Stderr, "lab[%s] entrega %s → %s (status %d, %d bytes)\n",
			h.Variante, h.ID, h.Endpoint, status, n)
	}
}

func buscar(variante, raw string) (int, int) {
	cli := clienteDe(variante)
	req, err := http.NewRequest("GET", raw, nil)
	if err != nil {
		return -1, 0
	}
	req.Header.Set("User-Agent", "lab-fetcher/1.0 (Go-http-client)")
	resp, err := cli.Do(req)
	if err != nil {
		return -2, 0
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
	return resp.StatusCode, len(b)
}

func clienteDe(variante string) *http.Client {
	tr := &http.Transport{DialContext: dialLegado, DisableKeepAlives: true}
	c := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	if variante == "estrito" {
		tr.DialContext = dialChecado
		c.CheckRedirect = func(*http.Request, []*http.Request) error {
			return errors.New("redirect recusado: o destino não foi revalidado")
		}
	}
	return c
}

func dialLegado(ctx context.Context, rede, addr string) (net.Conn, error) {
	host, porta, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 3 * time.Second}
	if ip := resolverLegado(host); ip != nil {
		return d.DialContext(ctx, rede, net.JoinHostPort(ip.String(), porta))
	}
	return d.DialContext(ctx, rede, addr)
}

func dialChecado(ctx context.Context, rede, addr string) (net.Conn, error) {
	host, porta, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var ips []net.IP
	if ip := resolverLegado(host); ip != nil {
		ips = []net.IP{ip}
	} else if r, err := net.LookupIP(host); err == nil {
		ips = r
	} else {
		return nil, err
	}
	for _, ip := range ips {
		if interno(ip) {
			return nil, errors.New("conexão recusada na hora do uso: destino interno " + ip.String())
		}
	}
	d := &net.Dialer{Timeout: 3 * time.Second}
	return d.DialContext(ctx, rede, net.JoinHostPort(ips[0].String(), porta))
}

func resolverLegado(host string) net.IP {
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
		v, ok := numeroLegado(p)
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

func numeroLegado(s string) (uint64, bool) {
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

func servicoInterno() {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(*atrasoInterno)
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "servico interno do lab\ncaminho: %s\n", r.URL.RequestURI())
	})
	mux.HandleFunc("/latest/meta-data/", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(*atrasoInterno)
		fmt.Fprint(w, "ami-id\nhostname\niam/\ninstance-id\n")
	})
	addr := fmt.Sprintf("127.0.0.1:%d", *portaInterna)
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, "lab: serviço interno:", err)
	}
}
