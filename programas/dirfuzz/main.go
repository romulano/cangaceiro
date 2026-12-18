package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/tls"
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const version = "1.0"

const toolName = "dirfuzz"

//go:embed wordlist_builtin.txt
var builtinWordlistRaw string

const builtinWordlistName = "builtin"

type ev map[string]any

var (
	jsonOut     bool
	jsonMu      sync.Mutex
	jsonW       *bufio.Writer
	jsonEnc     *json.Encoder
	jsonN       int
	jsonBegun   bool
	jsonStart   time.Time
	jsonEndOnce sync.Once
)

func jsonBegin(argv []string) {
	if !jsonOut {
		return
	}
	jsonW = bufio.NewWriter(os.Stdout)
	jsonEnc = json.NewEncoder(jsonW)
	jsonStart = time.Now()
	args := argv
	if args == nil {
		args = []string{}
	}
	jsonBegun = true
	emit("begin", ev{"v": 1, "argv": args, "start": jsonStart.UTC().Format(time.RFC3339)})
}

func emit(kind string, fields ev) {
	if !jsonOut {
		return
	}
	if fields == nil {
		fields = ev{}
	}
	fields["kind"] = kind
	fields["tool"] = toolName
	jsonMu.Lock()
	defer jsonMu.Unlock()
	switch kind {
	case "begin", "end", "log":
	default:
		jsonN++
	}
	jsonEnc.Encode(fields)
	jsonW.Flush()
}

func emitEnd(ok bool, errMsg string) {
	if !jsonOut || !jsonBegun {
		return
	}
	jsonEndOnce.Do(func() {
		jsonMu.Lock()
		n := jsonN
		jsonMu.Unlock()
		f := ev{"ok": ok, "count": n, "dur_ms": time.Since(jsonStart).Milliseconds()}
		if errMsg != "" {
			f["err"] = errMsg
		}
		emit("end", f)
	})
}

type wordlist struct {
	keyword string
	words   []string
	paths   []string
}

type intSet struct {
	all    bool
	values map[int]bool
	ranges [][2]int
}

func (s *intSet) empty() bool {
	return s == nil || (!s.all && len(s.values) == 0 && len(s.ranges) == 0)
}

func (s *intSet) has(v int) bool {
	if s == nil {
		return false
	}
	if s.all {
		return true
	}
	if s.values[v] {
		return true
	}
	for _, r := range s.ranges {
		if v >= r[0] && v <= r[1] {
			return true
		}
	}
	return false
}

func parseIntSet(spec string) *intSet {
	s := &intSet{values: map[int]bool{}}
	for _, p := range strings.Split(spec, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if p == "all" {
			s.all = true
			continue
		}
		if lo, hi, ok := strings.Cut(p, "-"); ok {
			a, e1 := strconv.Atoi(strings.TrimSpace(lo))
			b, e2 := strconv.Atoi(strings.TrimSpace(hi))
			if e1 == nil && e2 == nil {
				s.ranges = append(s.ranges, [2]int{a, b})
				continue
			}
		}
		if v, err := strconv.Atoi(p); err == nil {
			s.values[v] = true
		} else {
			die("valor numérico inválido em %q", spec)
		}
	}
	return s
}

type options struct {
	url         string
	method      string
	data        string
	headers     []string
	cookies     string
	wordlists   []wordlist
	mode        string
	threads     int
	timeout     time.Duration
	delay       time.Duration
	rate        int
	extensions  []string
	follow      bool
	proxy       string
	autocal     bool
	recursion   bool
	recDepth    int
	maxTime     time.Duration
	silent      bool
	verbose     bool
	ignoreCmt   bool
	stopOnAll   bool
	outFile     string
	outFormat   string
	matchStatus *intSet
	matchSize   *intSet
	matchWords  *intSet
	matchLines  *intSet
	matchRegex  *regexp.Regexp
	filtStatus  *intSet
	filtSize    *intSet
	filtWords   *intSet
	filtLines   *intSet
	filtRegex   *regexp.Regexp
	cmdline     string
}

type hit struct {
	Input       map[string]string `json:"input"`
	Position    int               `json:"position"`
	Status      int               `json:"status"`
	Length      int64             `json:"length"`
	Words       int               `json:"words"`
	Lines       int               `json:"lines"`
	ContentType string            `json:"content-type"`
	Redirect    string            `json:"redirectlocation"`
	Scraper     map[string]any    `json:"scraper"`
	Duration    int64             `json:"duration"`
	ResultFile  string            `json:"resultfile"`
	URL         string            `json:"url"`
	Host        string            `json:"host"`

	bodyRef   []byte
	methodRef string
}

func usage() {
	fmt.Fprintf(os.Stderr, `dirfuzz %s — fuzzer de conteúdo HTTP (substituto do ffuf para diretórios/arquivos/API)

USO
  dirfuzz -u <url-com-FUZZ> [-w <wordlist>] [opções]
  dirfuzz -u http://alvo/                 (sem -w: usa a wordlist embarcada e fuzza o caminho)

OBRIGATÓRIO
  -u <url>         URL contendo a palavra-chave FUZZ (ex.: http://alvo/FUZZ).
                   Sem -w, se a URL não tiver FUZZ, o caminho é fuzzado: http://alvo/ → http://alvo/FUZZ

OPCIONAL
  -w <arquivo>     wordlist; repetível. Mesma palavra-chave = UNIÃO dos arquivos
                   (sem repetir palavra); use "arquivo:KEYWORD" para nomear a
                   palavra-chave — chaves diferentes viram dimensões (-mode).
                   OMITIDO ou "-w builtin" (ou "-w -"): usa a WORDLIST EMBARCADA no
                   binário (descoberta de conteúdo comum, inclui IIS/ASP.NET). NÃO
                   procure wordlist no disco com find na raiz — use a embarcada.

REQUISIÇÃO
  -X <método>      método HTTP                                   (padrão: GET)
  -d <dados>       corpo da requisição (pode conter FUZZ)
  -H <"K: V">      header extra; repetível; pode conter FUZZ
  -b <cookies>     header Cookie pronto (ex.: "session=abc")
  -r               segue redirects                               (padrão: não)
  -x <proxy>       proxy HTTP (http://127.0.0.1:8080)
  -timeout <s>     timeout por requisição em segundos            (padrão: 10)

MATCHERS (o que É resultado)
  -mc <lista>      códigos aceitos; "all" aceita todos  (padrão: 200,204,301,302,307,401,403,405,500)
  -ms/-mw/-ml      tamanho / palavras / linhas aceitos (listas e faixas: 100-200)
  -mr <regex>      corpo casa com a regex

FILTROS (o que NÃO é resultado; aplicados depois dos matchers)
  -fc <lista>      códigos descartados (ex.: -mc all -fc 404)
  -fs/-fw/-fl      tamanho / palavras / linhas descartados
  -fr <regex>      corpo casa com a regex → descarta
  -ac              autocalibração: aprende o que é 404 falso e filtra sozinho

VARREDURA
  -e <.php,.txt>   extensões acrescentadas a cada palavra
  -t <n>           threads                                       (padrão: 40)
  -rate <n>        limite de requisições por segundo             (padrão: 0 = sem limite)
  -p <dur>         atraso entre requisições (ex.: 100ms)         (padrão: 0)
  -mode <modo>     múltiplas wordlists: clusterbomb|pitchfork    (padrão: clusterbomb)
  -recursion       reentra nos diretórios encontrados            (padrão: não)
  -recursion-depth <n>  profundidade máxima                      (padrão: 1)
  -maxtime <s>     tempo máximo total em segundos                (padrão: 0 = sem limite)
  -ic              ignora linhas iniciadas por # na wordlist

SAÍDA
  -o <arquivo>     grava o resultado
  -of <formato>    json|csv|md|txt — json é idêntico ao do ffuf  (padrão: json)
  -s               silencioso: só as palavras encontradas (bom para pipe)
  -v               verboso: mostra URL completa e redirect
  -json            stdout vira NDJSON de eventos (begin/http/end); o texto some
                   do stdout, o progresso continua no stderr, -o não muda
  -h, --help       esta ajuda

EXEMPLOS
  # diretórios, do jeito registrado em ctf-04 (mesma linha do ffuf)
  dirfuzz -u http://alvo-g.lab/FUZZ -w seclists/Discovery/Web-Content/raft-medium-directories.txt \
          -H "Cookie: session_token=abc" -mc all -fc 404 -t 40 -s -o logs/ffuf-dirs.json

  # arquivos com extensão, recursivo
  dirfuzz -u http://alvo/FUZZ -w seclists/Discovery/Web-Content/raft-medium-files.txt \
          -e .php,.txt,.bak,.zip -recursion -recursion-depth 2 -ac

  # rotas de API por POST JSON, filtrando o tamanho da resposta de erro
  dirfuzz -u http://alvo/api/v1/FUZZ -w rotas.txt -X POST -d '{}' \
          -H "Content-Type: application/json" -mc all -fc 404 -fs 21

  # dois parâmetros ao mesmo tempo (clusterbomb)
  dirfuzz -u 'http://alvo/index.php?PARAM=VAL' -w params.txt:PARAM -w vals.txt:VAL -fs 0

  # eventos NDJSON para o motor (uma linha por hit, em streaming)
  dirfuzz -u http://127.0.0.1:8000/FUZZ -w words.txt -mc all -fc 404 -json | jq -c .
`, version)
}

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "dirfuzz: "+format+"\n", a...)
	fmt.Fprintln(os.Stderr, `tente "dirfuzz -h"`)
	emitEnd(false, fmt.Sprintf(format, a...))
	os.Exit(2)
}

func parseArgs(argv []string) *options {
	o := &options{
		method: "GET", threads: 40, timeout: 10 * time.Second, mode: "clusterbomb",
		recDepth: 1, outFormat: "json",
		matchStatus: parseIntSet("200,204,301,302,307,401,403,405,500"),
	}
	o.cmdline = "dirfuzz " + strings.Join(argv, " ")
	next := func(i *int, name string) string {
		if *i+1 >= len(argv) {
			die("a opção %s exige um valor", name)
		}
		*i++
		return argv[*i]
	}
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		switch a {
		case "-h", "--help":
			usage()
			os.Exit(0)
		case "-u":
			o.url = next(&i, a)
		case "-w":
			spec := next(&i, a)
			path, kw := spec, "FUZZ"
			if p, k, ok := strings.Cut(spec, ":"); ok && k != "" && !strings.Contains(k, "/") {
				path, kw = p, k
			}
			if path == "-" || strings.EqualFold(path, builtinWordlistName) {
				path = builtinWordlistName
			}
			if ex := acharWordlist(o.wordlists, kw); ex >= 0 {
				o.wordlists[ex].paths = append(o.wordlists[ex].paths, path)
			} else {
				o.wordlists = append(o.wordlists, wordlist{keyword: kw, paths: []string{path}})
			}
		case "-X":
			o.method = strings.ToUpper(next(&i, a))
		case "-d", "--data":
			o.data = next(&i, a)
			if o.method == "GET" {
				o.method = "POST"
			}
		case "-H":
			o.headers = append(o.headers, next(&i, a))
		case "-b", "--cookie":
			o.cookies = next(&i, a)
		case "-r":
			o.follow = true
		case "-x":
			o.proxy = next(&i, a)
		case "-timeout":
			v, _ := strconv.Atoi(next(&i, a))
			o.timeout = time.Duration(v) * time.Second
		case "-mc":
			o.matchStatus = parseIntSet(next(&i, a))
		case "-ms":
			o.matchSize = parseIntSet(next(&i, a))
		case "-mw":
			o.matchWords = parseIntSet(next(&i, a))
		case "-ml":
			o.matchLines = parseIntSet(next(&i, a))
		case "-mr":
			o.matchRegex = mustRegex(next(&i, a))
		case "-fc":
			o.filtStatus = parseIntSet(next(&i, a))
		case "-fs":
			o.filtSize = parseIntSet(next(&i, a))
		case "-fw":
			o.filtWords = parseIntSet(next(&i, a))
		case "-fl":
			o.filtLines = parseIntSet(next(&i, a))
		case "-fr":
			o.filtRegex = mustRegex(next(&i, a))
		case "-ac", "-acc":
			o.autocal = true
		case "-e":
			for _, e := range strings.Split(next(&i, a), ",") {
				if e = strings.TrimSpace(e); e != "" {
					o.extensions = append(o.extensions, e)
				}
			}
		case "-t":
			o.threads, _ = strconv.Atoi(next(&i, a))
		case "-rate":
			o.rate, _ = strconv.Atoi(next(&i, a))
		case "-p", "-delay":
			d, err := time.ParseDuration(next(&i, a))
			if err != nil {
				die("-p inválido (use 100ms, 1s): %v", err)
			}
			o.delay = d
		case "-mode":
			o.mode = next(&i, a)
		case "-recursion":
			o.recursion = true
		case "-recursion-depth":
			o.recDepth, _ = strconv.Atoi(next(&i, a))
			o.recursion = true
		case "-maxtime", "-maxtime-job":
			v, _ := strconv.Atoi(next(&i, a))
			o.maxTime = time.Duration(v) * time.Second
		case "-ic":
			o.ignoreCmt = true
		case "-o":
			o.outFile = next(&i, a)
		case "-of":
			o.outFormat = next(&i, a)
		case "-s", "-silent":
			o.silent = true
		case "-v":
			o.verbose = true
		case "-json", "--json":
			jsonOut = true
		case "-c", "-noninteractive", "-se", "-sf", "-sa":
		default:
			die("opção desconhecida: %s", a)
		}
	}
	if o.url == "" {
		usage()
		fmt.Fprintln(os.Stderr, "\ndirfuzz: falta -u")
		os.Exit(2)
	}
	if len(o.wordlists) == 0 {
		o.wordlists = append(o.wordlists, wordlist{keyword: "FUZZ", paths: []string{builtinWordlistName}})
		if !strings.Contains(o.url, "FUZZ") {
			if !strings.HasSuffix(o.url, "/") {
				o.url += "/"
			}
			o.url += "FUZZ"
		}
	}
	if o.threads < 1 {
		o.threads = 1
	}
	if o.recDepth < 1 {
		o.recDepth = 1
	}
	return o
}

func parseProxy(s string) (*url.URL, error) {
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	return url.Parse(s)
}

func mustRegex(s string) *regexp.Regexp {
	re, err := regexp.Compile(s)
	if err != nil {
		die("regex inválida %q: %v", s, err)
	}
	return re
}

func acharWordlist(ws []wordlist, kw string) int {
	for i := range ws {
		if ws[i].keyword == kw {
			return i
		}
	}
	return -1
}

func loadWords(w *wordlist, ignoreComments bool) {
	visto := make(map[string]struct{})
	for _, path := range w.paths {
		var rc io.ReadCloser
		builtin := path == builtinWordlistName
		if builtin {
			rc = io.NopCloser(strings.NewReader(builtinWordlistRaw))
		} else {
			f, err := os.Open(path)
			if err != nil {
				die("wordlist: %v", err)
			}
			rc = f
		}
		sc := bufio.NewScanner(rc)
		sc.Buffer(make([]byte, 1024*1024), 1024*1024)
		for sc.Scan() {
			line := strings.TrimRight(sc.Text(), "\r\n")
			if line == "" {
				continue
			}
			if (ignoreComments || builtin) && strings.HasPrefix(line, "#") {
				continue
			}
			if _, rep := visto[line]; rep {
				continue
			}
			visto[line] = struct{}{}
			w.words = append(w.words, line)
		}
		erroLeitura := sc.Err()
		rc.Close()
		if erroLeitura != nil {
			die("lendo wordlist %s: %v", path, erroLeitura)
		}
	}
}

type payload struct {
	values   map[string]string
	position int
}

func buildPayloads(o *options) []payload {
	if len(o.wordlists) == 1 {
		w := o.wordlists[0]
		words := applyExtensions(w.words, o.extensions)
		out := make([]payload, 0, len(words))
		for i, s := range words {
			out = append(out, payload{values: map[string]string{w.keyword: s}, position: i + 1})
		}
		return out
	}
	lists := make([][]string, len(o.wordlists))
	for i, w := range o.wordlists {
		lists[i] = w.words
		if i == 0 {
			lists[i] = applyExtensions(w.words, o.extensions)
		}
	}
	var out []payload
	if o.mode == "pitchfork" {
		n := len(lists[0])
		for _, l := range lists {
			if len(l) < n {
				n = len(l)
			}
		}
		for i := 0; i < n; i++ {
			v := map[string]string{}
			for k, l := range lists {
				v[o.wordlists[k].keyword] = l[i]
			}
			out = append(out, payload{values: v, position: i + 1})
		}
		return out
	}
	idx := make([]int, len(lists))
	pos := 0
	for {
		v := map[string]string{}
		for k := range lists {
			v[o.wordlists[k].keyword] = lists[k][idx[k]]
		}
		pos++
		out = append(out, payload{values: v, position: pos})
		k := len(lists) - 1
		for k >= 0 {
			idx[k]++
			if idx[k] < len(lists[k]) {
				break
			}
			idx[k] = 0
			k--
		}
		if k < 0 {
			return out
		}
	}
}

func applyExtensions(words, exts []string) []string {
	if len(exts) == 0 {
		return words
	}
	out := make([]string, 0, len(words)*(len(exts)+1))
	for _, w := range words {
		out = append(out, w)
		for _, e := range exts {
			out = append(out, w+e)
		}
	}
	return out
}

func replaceAll(s string, vals map[string]string) string {
	for k, v := range vals {
		s = strings.ReplaceAll(s, k, v)
	}
	return s
}

type fuzzer struct {
	o      *options
	client *http.Client
	hits   []hit
	mu     sync.Mutex
	done   int64
	errs   int64
	start  time.Time
	seen   map[string]bool
}

func newFuzzer(o *options) *fuzzer {
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:        o.threads * 2,
		MaxIdleConnsPerHost: o.threads * 2,
		MaxConnsPerHost:     o.threads * 2,
		IdleConnTimeout:     30 * time.Second,
		DisableCompression:  true,
		DialContext:         (&net.Dialer{Timeout: o.timeout, KeepAlive: 30 * time.Second}).DialContext,
	}
	if o.proxy != "" {
		u, err := parseProxy(o.proxy)
		if err != nil {
			die("proxy inválido: %v", err)
		}
		tr.Proxy = http.ProxyURL(u)
	}
	c := &http.Client{Transport: tr, Timeout: o.timeout}
	if !o.follow {
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return &fuzzer{o: o, client: c, start: time.Now(), seen: map[string]bool{}}
}

func (f *fuzzer) request(ctx context.Context, p payload) (*hit, error) {
	o := f.o
	url := replaceAll(o.url, p.values)
	body := replaceAll(o.data, p.values)
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, replaceAll(o.method, p.values), url, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "dirfuzz/"+version)
	for _, h := range o.headers {
		k, v, ok := strings.Cut(replaceAll(h, p.values), ":")
		if !ok {
			die("header inválido (use \"Nome: valor\"): %s", h)
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if strings.EqualFold(k, "Host") {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	if o.cookies != "" {
		req.Header.Set("Cookie", replaceAll(o.cookies, p.values))
	}
	if body != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	t0 := time.Now()
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	dur := time.Since(t0)

	h := &hit{
		Input:       map[string]string{"FFUFHASH": hashOf(p.values)},
		Position:    p.position,
		Status:      resp.StatusCode,
		Length:      int64(len(data)),
		Words:       len(bytes.Fields(data)),
		Lines:       bytes.Count(data, []byte("\n")),
		ContentType: resp.Header.Get("Content-Type"),
		Redirect:    resp.Header.Get("Location"),
		Scraper:     map[string]any{},
		Duration:    dur.Nanoseconds(),
		URL:         url,
		Host:        req.Host,
		methodRef:   req.Method,
	}
	if h.Host == "" {
		h.Host = req.URL.Host
	}
	for k, v := range p.values {
		h.Input[k] = v
	}
	if h.Length > 0 && !bytes.HasSuffix(data, []byte("\n")) {
		h.Lines++
	}
	h.bodyRef = data
	return h, nil
}

func hashOf(vals map[string]string) string {
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteString(vals[k])
	}
	sum := md5.Sum([]byte(b.String()))
	return fmt.Sprintf("%x", sum)[:7]
}

func (f *fuzzer) accept(h *hit) bool {
	o := f.o
	if !o.matchStatus.empty() && !o.matchStatus.has(h.Status) {
		return false
	}
	if !o.matchSize.empty() && !o.matchSize.has(int(h.Length)) {
		return false
	}
	if !o.matchWords.empty() && !o.matchWords.has(h.Words) {
		return false
	}
	if !o.matchLines.empty() && !o.matchLines.has(h.Lines) {
		return false
	}
	if o.matchRegex != nil && !o.matchRegex.Match(h.bodyRef) {
		return false
	}
	if o.filtStatus.has(h.Status) || o.filtSize.has(int(h.Length)) ||
		o.filtWords.has(h.Words) || o.filtLines.has(h.Lines) {
		return false
	}
	if o.filtRegex != nil && o.filtRegex.Match(h.bodyRef) {
		return false
	}
	return true
}

var (
	tituloRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	espacoRe = regexp.MustCompile(`\s+`)
)

func extrairTitulo(body []byte) string {
	m := tituloRe.FindSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	t := strings.TrimSpace(espacoRe.ReplaceAllString(string(m[1]), " "))
	if len(t) > 120 {
		t = t[:120]
	}
	return t
}

func (f *fuzzer) autocalibrate(ctx context.Context) {
	probes := []string{
		"dirfuzz-nao-existe-a9f3c1", "dirfuzz-nao-existe-a9f3c1/", ".dirfuzz-b7e2",
		"dirfuzz-nao-existe-a9f3c1.html", "admin/dirfuzz-nao-existe-a9f3c1",
	}
	sizes := map[int]int{}
	var status int
	for _, p := range probes {
		h, err := f.request(ctx, payload{values: firstKeyword(f.o, p), position: 0})
		if err != nil {
			continue
		}
		status = h.Status
		sizes[int(h.Length)]++
	}
	if len(sizes) == 0 {
		return
	}
	if f.o.filtSize == nil {
		f.o.filtSize = &intSet{values: map[int]bool{}}
	}
	var added []string
	for s, n := range sizes {
		if n >= 2 {
			f.o.filtSize.values[s] = true
			added = append(added, strconv.Itoa(s))
		}
	}
	if len(added) > 0 && !f.o.silent {
		fmt.Fprintf(os.Stderr, "[*] autocalibração: status %d, filtrando tamanho %s\n",
			status, strings.Join(added, ","))
	}
}

func firstKeyword(o *options, val string) map[string]string {
	m := map[string]string{}
	for _, w := range o.wordlists {
		m[w.keyword] = val
	}
	return m
}

func (f *fuzzer) run(ctx context.Context, payloads []payload, depth int, base string) {
	o := f.o
	jobs := make(chan payload, o.threads*2)
	var wg sync.WaitGroup
	var limiter <-chan time.Time
	if o.rate > 0 {
		t := time.NewTicker(time.Second / time.Duration(o.rate))
		defer t.Stop()
		limiter = t.C
	}

	var recurse []string
	var recMu sync.Mutex

	for i := 0; i < o.threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				if ctx.Err() != nil {
					return
				}
				if o.delay > 0 {
					time.Sleep(o.delay)
				}
				h, err := f.request(ctx, p)
				atomic.AddInt64(&f.done, 1)
				if err != nil {
					atomic.AddInt64(&f.errs, 1)
					continue
				}
				if !f.accept(h) {
					continue
				}
				f.mu.Lock()
				key := fmt.Sprintf("%s|%d|%d", h.URL, h.Status, h.Length)
				dup := f.seen[key]
				if !dup {
					f.seen[key] = true
					stored := *h
					stored.bodyRef = nil
					f.hits = append(f.hits, stored)
				}
				f.mu.Unlock()
				if dup {
					continue
				}
				f.report(h)
				if o.recursion && depth < o.recDepth && isDir(h) {
					recMu.Lock()
					recurse = append(recurse, mainWord(o, h))
					recMu.Unlock()
				}
			}
		}()
	}

	go func() {
		defer close(jobs)
		for _, p := range payloads {
			if limiter != nil {
				select {
				case <-limiter:
				case <-ctx.Done():
					return
				}
			}
			select {
			case jobs <- p:
			case <-ctx.Done():
				return
			}
		}
	}()

	if !o.silent {
		stop := make(chan struct{})
		go f.progress(stop, len(payloads))
		wg.Wait()
		close(stop)
	} else {
		wg.Wait()
	}

	for _, dir := range recurse {
		if ctx.Err() != nil {
			return
		}
		sub := *o
		sub.url = strings.Replace(o.url, o.wordlists[0].keyword,
			dir+"/"+o.wordlists[0].keyword, 1)
		if !o.silent {
			fmt.Fprintf(os.Stderr, "[*] recursão (nível %d): %s\n", depth+1, sub.url)
		}
		subF := &fuzzer{o: &sub, client: f.client, start: f.start, seen: f.seen}
		subF.run(ctx, payloads, depth+1, base)
		f.mu.Lock()
		f.hits = append(f.hits, subF.hits...)
		f.mu.Unlock()
	}
}

func isDir(h *hit) bool {
	return h.Status/100 == 2 || (h.Status == 301 || h.Status == 302) &&
		strings.HasSuffix(strings.TrimSuffix(h.Redirect, "/"), strings.TrimSuffix(h.URL, "/"))
}

func mainWord(o *options, h *hit) string { return h.Input[o.wordlists[0].keyword] }

func (f *fuzzer) report(h *hit) {
	if jsonOut {
		e := ev{
			"url":    h.URL,
			"status": h.Status,
			"len":    h.Length,
			"words":  h.Words,
			"lines":  h.Lines,
		}
		if h.methodRef != "" {
			e["method"] = h.methodRef
		}
		if h.Redirect != "" {
			e["redirect"] = h.Redirect
		}
		if h.ContentType != "" {
			e["ctype"] = h.ContentType
		}
		if h.bodyRef != nil {
			e["sim"] = SimHashHex(SimHash(h.bodyRef))
			if t := extrairTitulo(h.bodyRef); t != "" {
				e["title"] = t
			}
		}
		e["ms"] = h.Duration / 1e6
		emit("http", e)
		return
	}
	if f.o.silent {
		fmt.Println(h.Input[f.o.wordlists[0].keyword])
		return
	}
	word := h.Input[f.o.wordlists[0].keyword]
	extra := ""
	if h.Redirect != "" {
		extra = " -> " + h.Redirect
	}
	if f.o.verbose {
		word = h.URL
	}
	fmt.Printf("%-40s [Status: %d, Size: %d, Words: %d, Lines: %d, Duration: %dms]%s\n",
		word, h.Status, h.Length, h.Words, h.Lines, h.Duration/1e6, extra)
}

func (f *fuzzer) progress(stop <-chan struct{}, total int) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			d := atomic.LoadInt64(&f.done)
			el := time.Since(f.start)
			fmt.Fprintf(os.Stderr, "\r:: Progress: [%d/%d] :: %.0f req/sec :: Duration: [%s] :: Errors: %d ::  ",
				d, total, float64(d)/el.Seconds(), el.Truncate(time.Second), atomic.LoadInt64(&f.errs))
		case <-stop:
			fmt.Fprintf(os.Stderr, "\r%s\r", strings.Repeat(" ", 100))
			return
		}
	}
}

func main() {
	o := parseArgs(os.Args[1:])
	jsonBegin(os.Args[1:])
	if !strings.Contains(o.url+o.data+strings.Join(o.headers, "")+o.cookies, o.wordlists[0].keyword) {
		die("a palavra-chave %s não aparece na URL, no corpo nem nos headers", o.wordlists[0].keyword)
	}
	for i := range o.wordlists {
		loadWords(&o.wordlists[i], o.ignoreCmt)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if o.maxTime > 0 {
		var c2 context.CancelFunc
		ctx, c2 = context.WithTimeout(ctx, o.maxTime)
		defer c2()
	}

	f := newFuzzer(o)
	payloads := buildPayloads(o)
	if !o.silent {
		fmt.Fprintf(os.Stderr, "dirfuzz %s :: %s :: %d payloads :: %d threads\n",
			version, o.url, len(payloads), o.threads)
	}
	if o.autocal {
		f.autocalibrate(ctx)
	}
	f.run(ctx, payloads, 0, o.url)

	sort.Slice(f.hits, func(i, j int) bool { return f.hits[i].Position < f.hits[j].Position })
	if !o.silent {
		fmt.Fprintf(os.Stderr, "[*] %d resultado(s) em %.1fs (%d erros)\n",
			len(f.hits), time.Since(f.start).Seconds(), f.errs)
	}
	if o.outFile != "" {
		if err := writeOutput(o, f.hits); err != nil {
			fmt.Fprintf(os.Stderr, "[!] gravando %s: %v\n", o.outFile, err)
			emitEnd(false, fmt.Sprintf("gravando %s: %v", o.outFile, err))
			os.Exit(1)
		}
	}
	ok, errMsg := true, ""
	done, errs := atomic.LoadInt64(&f.done), atomic.LoadInt64(&f.errs)
	switch {
	case ctx.Err() == context.DeadlineExceeded:
		ok, errMsg = false, "tempo máximo (-maxtime) excedido"
	case ctx.Err() != nil:
		ok, errMsg = false, "interrompido: "+ctx.Err().Error()
	case done > 0 && errs == done:
		ok, errMsg = false, fmt.Sprintf("todas as %d requisições falharam (alvo inacessível?)", errs)
	}
	emitEnd(ok, errMsg)
}

func writeOutput(o *options, hits []hit) error {
	fh, err := os.Create(o.outFile)
	if err != nil {
		return err
	}
	defer fh.Close()
	switch strings.ToLower(o.outFormat) {
	case "json", "ejson":
		out := map[string]any{
			"commandline": o.cmdline,
			"time":        time.Now().Format(time.RFC3339),
			"results":     hits,
			"config": map[string]any{
				"cmdline": o.cmdline, "url": o.url, "method": o.method, "data": o.data,
				"headers": o.headers, "threads": o.threads, "extensions": o.extensions,
				"recursion": o.recursion, "recursion_depth": o.recDepth,
				"autocalibration": o.autocal, "outputfile": o.outFile,
				"outputformat": o.outFormat, "tool": "dirfuzz/" + version,
			},
		}
		enc := json.NewEncoder(fh)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	case "csv":
		w := csv.NewWriter(fh)
		defer w.Flush()
		w.Write([]string{"input", "position", "status", "length", "words", "lines", "content-type", "redirect", "url"})
		for _, h := range hits {
			w.Write([]string{h.Input[o.wordlists[0].keyword], strconv.Itoa(h.Position),
				strconv.Itoa(h.Status), strconv.FormatInt(h.Length, 10), strconv.Itoa(h.Words),
				strconv.Itoa(h.Lines), h.ContentType, h.Redirect, h.URL})
		}
		return nil
	case "md":
		fmt.Fprintln(fh, "| input | status | length | words | lines | url |")
		fmt.Fprintln(fh, "|---|---|---|---|---|---|")
		for _, h := range hits {
			fmt.Fprintf(fh, "| %s | %d | %d | %d | %d | %s |\n",
				h.Input[o.wordlists[0].keyword], h.Status, h.Length, h.Words, h.Lines, h.URL)
		}
		return nil
	default:
		for _, h := range hits {
			fmt.Fprintf(fh, "%s\t%d\t%d\t%s\n", h.Input[o.wordlists[0].keyword], h.Status, h.Length, h.URL)
		}
		return nil
	}
}
