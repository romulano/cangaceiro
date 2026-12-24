// paramfuzz: descobre parâmetros GET/POST reativos comparando respostas com um baseline.
// Uso exclusivo em alvos com autorização.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	defaultUA = "Mozilla/5.0 (Windows NT 10.0; Win64) AppleWebKit/537.36"
	maxBody   = 20 << 20
)

type response struct {
	Status int
	Len    int
	SHA256 string
}

type baselineEvent struct {
	Type   string `json:"type"`
	Method string `json:"method"`
	Route  string `json:"route"`
	Status int    `json:"status"`
	Len    int    `json:"len"`
	SHA256 string `json:"sha256"`
}

type hitEvent struct {
	Type           string `json:"type"`
	Pass           int    `json:"pass"`
	Method         string `json:"method"`
	Route          string `json:"route"`
	Param          string `json:"param"`
	Value          string `json:"value"`
	Status         int    `json:"status"`
	Len            int    `json:"len"`
	SHA256         string `json:"sha256"`
	BaselineStatus int    `json:"baseline_status"`
	BaselineLen    int    `json:"baseline_len"`
}

type errorEvent struct {
	Type   string `json:"type"`
	Stage  string `json:"stage"`
	Method string `json:"method"`
	Route  string `json:"route"`
	Param  string `json:"param,omitempty"`
	Error  string `json:"error"`
}

type summaryEvent struct {
	Type        string `json:"type"`
	Routes      int    `json:"routes"`
	Params      int    `json:"params"`
	Hits        int    `json:"hits"`
	Errors      int    `json:"errors"`
	Interrupted bool   `json:"interrupted"`
}

// target identifica um par rota+parâmetro.
type target struct {
	route string
	param string
}

type fuzzer struct {
	client       *http.Client
	base         string
	ua           string
	concurrency  int
	tolerance    int
	postBaseline bool
	jsonOut      bool
	verbose      bool

	baselines map[string]response // chave: método + espaço + rota

	mu     sync.Mutex // protege a saída e os campos abaixo
	enc    *json.Encoder
	hits   int
	errs   int
	hitSet map[target]bool
}

func usage() {
	out := flag.CommandLine.Output()
	fmt.Fprint(out, `paramfuzz - fuzza nomes de parâmetro GET/POST e compara com o baseline da rota.
Use somente em alvos para os quais você tem autorização.

Uso:
  paramfuzz -base URL -wordlist ARQUIVO [flags]

Exemplo:
  paramfuzz -base http://host -routes /,/services,/admin/login \
    -wordlist params.txt -value index -concurrency 40 -json

Flags:
`)
	flag.PrintDefaults()
}

func usageError(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "erro: "+format+"\n", args...)
	fmt.Fprintln(os.Stderr, "use -h para ajuda")
	os.Exit(2)
}

func main() {
	base := flag.String("base", "", "URL base do alvo, http ou https (obrigatório)")
	routesArg := flag.String("routes", "/", "rotas separadas por vírgula")
	wordlist := flag.String("wordlist", "", "arquivo com um nome de parâmetro por linha (obrigatório)")
	ua := flag.String("ua", defaultUA, "cabeçalho User-Agent")
	value := flag.String("value", "index", "valor enviado em cada parâmetro")
	value2 := flag.String("value2", "", "valor da segunda passada, só nos parâmetros com hit (vazio = não roda)")
	concurrency := flag.Int("concurrency", 40, "máximo de requisições simultâneas")
	timeout := flag.Duration("timeout", 5*time.Second, "timeout por requisição")
	tolerance := flag.Int("tolerance", 5, "diferença de tamanho em bytes tolerada antes de contar como hit")
	postBaseline := flag.Bool("post-baseline", false, "compara POST com um baseline POST de corpo vazio, em vez do baseline GET")
	insecure := flag.Bool("insecure", false, "não valida o certificado TLS")
	jsonOut := flag.Bool("json", false, "saída NDJSON (um objeto por linha)")
	verbose := flag.Bool("v", false, "mostra baselines e cada erro de requisição no stderr")
	flag.Usage = usage
	flag.Parse()

	if flag.NArg() > 0 {
		usageError("argumento inesperado: %q", flag.Arg(0))
	}
	if *base == "" {
		usageError("-base é obrigatório")
	}
	if *wordlist == "" {
		usageError("-wordlist é obrigatório")
	}
	if *concurrency < 1 {
		usageError("-concurrency deve ser >= 1")
	}
	if *timeout <= 0 {
		usageError("-timeout deve ser maior que zero")
	}
	if *tolerance < 0 {
		usageError("-tolerance não pode ser negativo")
	}
	u, err := url.Parse(*base)
	if err != nil {
		usageError("-base inválido: %v", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		usageError("-base deve ter o formato http://host ou https://host")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		usageError("-base não pode conter query nem fragmento")
	}

	routes := parseRoutes(*routesArg)
	if len(routes) == 0 {
		usageError("nenhuma rota informada em -routes")
	}
	for _, r := range routes {
		if _, err := url.Parse(strings.TrimRight(*base, "/") + r); err != nil {
			usageError("rota inválida %q: %v", r, err)
		}
	}
	params, err := readWordlist(*wordlist)
	if err != nil {
		usageError("não foi possível ler a wordlist: %v", err)
	}
	if len(params) == 0 {
		usageError("a wordlist não contém nenhum parâmetro")
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConns = *concurrency
	transport.MaxIdleConnsPerHost = *concurrency
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: *insecure}

	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)

	f := &fuzzer{
		client: &http.Client{
			Transport: transport,
			Timeout:   *timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		base:         strings.TrimRight(*base, "/"),
		ua:           *ua,
		concurrency:  *concurrency,
		tolerance:    *tolerance,
		postBaseline: *postBaseline,
		jsonOut:      *jsonOut,
		verbose:      *verbose,
		baselines:    make(map[string]response),
		enc:          enc,
		hitSet:       make(map[target]bool),
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var active []string
	for _, r := range routes {
		if ctx.Err() != nil {
			break
		}
		if f.collectBaseline(ctx, r) {
			active = append(active, r)
		}
	}

	targets := make([]target, 0, len(active)*len(params))
	for _, r := range active {
		for _, p := range params {
			targets = append(targets, target{r, p})
		}
	}
	f.run(ctx, targets, *value, 1)

	if *value2 != "" && ctx.Err() == nil {
		// run já terminou: hitSet pode ser lido sem lock.
		var second []target
		for _, t := range targets {
			if f.hitSet[t] {
				second = append(second, t)
			}
		}
		if len(second) > 0 {
			if !f.jsonOut {
				fmt.Fprintf(os.Stderr, "segunda passada: %d pares rota/param com -value2\n", len(second))
			}
			f.run(ctx, second, *value2, 2)
		}
	}

	interrupted := ctx.Err() != nil
	if f.jsonOut {
		f.emit(summaryEvent{"summary", len(active), len(params), f.hits, f.errs, interrupted})
	} else {
		fmt.Printf("done: %d rotas, %d params, %d hits\n", len(active), len(params), f.hits)
		if f.errs > 0 {
			fmt.Fprintf(os.Stderr, "aviso: %d requisições falharam (use -v para detalhes)\n", f.errs)
		}
		if interrupted {
			fmt.Fprintln(os.Stderr, "aviso: execução interrompida, resultado parcial")
		}
	}

	switch {
	case interrupted:
		os.Exit(130)
	case len(active) == 0:
		os.Exit(1)
	}
}

func parseRoutes(s string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, r := range strings.Split(s, ",") {
		r = strings.TrimSpace(r)
		r, _, _ = strings.Cut(r, "#")
		if r == "" {
			continue
		}
		if !strings.HasPrefix(r, "/") {
			r = "/" + r
		}
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}

func readWordlist(path string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	seen := make(map[string]bool)
	var out []string
	sc := bufio.NewScanner(file)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		p := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if p == "" || strings.HasPrefix(p, "#") || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out, sc.Err()
}

// request envia a requisição; form vazio significa sem parâmetro extra.
func (f *fuzzer) request(ctx context.Context, method, route, form string) (response, error) {
	targetURL := f.base + route
	var body io.Reader
	if method == http.MethodPost {
		body = strings.NewReader(form)
	} else if form != "" {
		sep := "?"
		if strings.Contains(route, "?") {
			sep = "&"
		}
		targetURL += sep + form
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, body)
	if err != nil {
		return response{}, err
	}
	req.Header.Set("User-Agent", f.ua)
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return response{}, err
	}
	defer resp.Body.Close()

	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return response{}, fmt.Errorf("leitura do corpo: %w", err)
	}
	return response{resp.StatusCode, int(n), hex.EncodeToString(h.Sum(nil))}, nil
}

func (f *fuzzer) collectBaseline(ctx context.Context, route string) bool {
	methods := []string{http.MethodGet}
	if f.postBaseline {
		methods = append(methods, http.MethodPost)
	}
	for _, m := range methods {
		r, err := f.request(ctx, m, route, "")
		if err != nil {
			f.reportError(ctx, "baseline", m, route, "", err)
			return false
		}
		f.baselines[m+" "+route] = r
		if f.jsonOut {
			f.emit(baselineEvent{"baseline", m, route, r.Status, r.Len, r.SHA256})
		} else if f.verbose {
			fmt.Fprintf(os.Stderr, "BASELINE method=%s route=%s status=%d len=%d sha256=%s\n", m, route, r.Status, r.Len, r.SHA256)
		}
	}
	return true
}

func (f *fuzzer) run(ctx context.Context, targets []target, value string, pass int) {
	sem := make(chan struct{}, f.concurrency)
	var wg sync.WaitGroup
	defer wg.Wait()

	for _, t := range targets {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			select {
			case <-ctx.Done():
				return
			case sem <- struct{}{}:
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				f.probe(ctx, t, method, value, pass)
			}()
		}
	}
}

func (f *fuzzer) probe(ctx context.Context, t target, method, value string, pass int) {
	form := url.QueryEscape(t.param) + "=" + url.QueryEscape(value)
	r, err := f.request(ctx, method, t.route, form)
	if err != nil {
		f.reportError(ctx, "fuzz", method, t.route, t.param, err)
		return
	}

	key := http.MethodGet + " " + t.route
	if f.postBaseline {
		key = method + " " + t.route
	}
	b := f.baselines[key]
	diff := r.Len - b.Len
	if diff < 0 {
		diff = -diff
	}
	if r.Status == b.Status && diff <= f.tolerance {
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	f.hits++
	f.hitSet[t] = true
	if f.jsonOut {
		f.encode(hitEvent{"hit", pass, method, t.route, t.param, value, r.Status, r.Len, r.SHA256, b.Status, b.Len})
		return
	}
	fmt.Printf("HIT method=%s route=%s param=%s status=%d len=%d baseline_len=%d\n",
		method, t.route, t.param, r.Status, r.Len, b.Len)
}

func (f *fuzzer) reportError(ctx context.Context, stage, method, route, param string, err error) {
	// Cancelamento pelo usuário não é falha do alvo.
	if ctx.Err() != nil && errors.Is(err, context.Canceled) {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.errs++
	if f.jsonOut {
		f.encode(errorEvent{"error", stage, method, route, param, err.Error()})
		return
	}
	if stage == "baseline" {
		fmt.Fprintf(os.Stderr, "erro: baseline %s %s falhou, rota ignorada: %v\n", method, route, err)
	} else if f.verbose {
		fmt.Fprintf(os.Stderr, "erro: %s %s param=%s: %v\n", method, route, param, err)
	}
}

func (f *fuzzer) emit(v any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.encode(v)
}

// encode exige f.mu travado.
func (f *fuzzer) encode(v any) {
	if err := f.enc.Encode(v); err != nil {
		fmt.Fprintf(os.Stderr, "erro ao escrever a saída: %v\n", err)
		os.Exit(1)
	}
}
