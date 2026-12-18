package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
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

const toolName = "vhostfuzz"

type ev map[string]any

var (
	jsonOut   bool
	jsonMu    sync.Mutex
	jsonW     *bufio.Writer
	jsonEnc   *json.Encoder
	jsonN     int
	jsonBegun bool
	jsonEnded bool
	jsonStart time.Time
)

func emit(kind string, fields ev) {
	if !jsonOut {
		return
	}
	fields["kind"] = kind
	fields["tool"] = toolName
	jsonMu.Lock()
	defer jsonMu.Unlock()
	if kind != "begin" && kind != "end" && kind != "log" {
		jsonN++
	}
	_ = jsonEnc.Encode(fields)
	_ = jsonW.Flush()
}

func emitBegin(argv []string) {
	if !jsonOut {
		return
	}
	jsonMu.Lock()
	jsonBegun = true
	jsonMu.Unlock()
	emit("begin", ev{"v": 1, "argv": argv, "start": jsonStart.UTC().Format(time.RFC3339)})
}

func emitEnd(ok bool, errMsg string) {
	if !jsonOut {
		return
	}
	jsonMu.Lock()
	if !jsonBegun || jsonEnded {
		jsonMu.Unlock()
		return
	}
	jsonEnded = true
	n := jsonN
	jsonMu.Unlock()
	f := ev{"ok": ok, "count": n, "dur_ms": time.Since(jsonStart).Milliseconds()}
	if errMsg != "" {
		f["err"] = errMsg
	}
	emit("end", f)
}

type options struct {
	url        string
	ip         string
	domain     string
	scheme     string
	port       string
	hostTmpl   string
	wordlists  []string
	headers    []string
	threads    int
	timeout    time.Duration
	rate       int
	follow     bool
	silent     bool
	verbose    bool
	printHosts bool
	noBaseline bool
	outFile    string
	outFormat  string
	jsonOut    bool
	mc, fc     *intSet
	fs, fw, fl *intSet
	cmdline    string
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
		if p = strings.TrimSpace(p); p == "" {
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
		v, err := strconv.Atoi(p)
		if err != nil {
			die("valor numérico inválido em %q", spec)
		}
		s.values[v] = true
	}
	return s
}

type vhostHit struct {
	Vhost    string `json:"vhost"`
	Word     string `json:"word"`
	Status   int    `json:"status"`
	Length   int    `json:"length"`
	Words    int    `json:"words"`
	Lines    int    `json:"lines"`
	Title    string `json:"title,omitempty"`
	Redirect string `json:"redirect,omitempty"`
	Server   string `json:"server,omitempty"`
	Duration int64  `json:"duration_ns"`

	simRef uint64
}

func usage() {
	fmt.Fprintf(os.Stderr, `vhostfuzz %s — descoberta de virtual hosts / subdomínios pelo header Host

USO
  vhostfuzz -ip <ip> -domain <dominio> -w <wordlist> [opções]        (atalho)
  vhostfuzz -u <url> -H "Host: FUZZ.dominio" -w <wordlist> [opções]  (compatível com ffuf)

ALVO
  -ip <ip>         IP do servidor que responde (o Host é que varia)
  -domain <dom>    domínio base; o fuzz vira FUZZ.<dom>
  -u <url>         URL completa (use com -H "Host: FUZZ...."); dispensa -ip/-domain
  -H <"K: V">      header extra; o que contiver FUZZ vira o alvo do fuzz
  -scheme <s>      http|https quando se usa -ip                       (padrão: http)
  -port <p>        porta quando se usa -ip                            (padrão: 80/443)
  -w <arquivo>     wordlist de subdomínios (obrigatório); repetível — várias
                   listas viram a união delas, sem palavra repetida

ORÁCULO
  Por padrão calcula uma BASELINE (3 hosts inexistentes) e reporta só o que difere
  dela em status, tamanho, palavras, linhas ou hash do corpo. É o que separa vhost
  real de "o servidor responde 200 para qualquer Host".
  -no-baseline     desliga a baseline automática (use com -fs/-fc manuais)
  -fs/-fw/-fl      descarta por tamanho / palavras / linhas (listas e faixas)
  -mc/-fc          aceita / descarta por status

VARREDURA
  -t <n>           threads                                            (padrão: 40)
  -rate <n>        limite de requisições por segundo                  (padrão: 0)
  -timeout <s>     timeout por requisição em segundos                 (padrão: 10)
  -r               segue redirects                                    (padrão: não)

SAÍDA
  -s               silencioso: só os vhosts encontrados (para pipe)
  -ctf-host        imprime as linhas "ctf-host add <ip> <vhost>" prontas para colar
  -v               verboso: mostra também os descartados pela baseline
  -json            stdout em NDJSON (eventos begin/vhost/end) para o motor;
                   o texto legível some do stdout, o progresso segue no stderr
  -o <arquivo>     grava resultado
  -of json|txt     formato                                            (padrão: json)
  -h, --help       esta ajuda

EXEMPLOS
  # atalho: descobre vhosts de alvo-b.lab e já imprime o comando do ctf-host
  vhostfuzz -ip 172.20.11.152 -domain alvo-b.lab \
            -w seclists/Discovery/DNS/subdomains-top1million-5000.txt -ctf-host

  # forma compatível com o ffuf registrado nos relatórios
  vhostfuzz -u http://172.20.11.152/ -H "Host: FUZZ.alvo-b.lab" \
            -w seclists/Discovery/DNS/subdomains-top1million-5000.txt -fs 4242

  # HTTPS em porta alternativa, saída para arquivo
  vhostfuzz -ip 172.20.2.87 -domain corp.lab -scheme https -port 8443 \
            -w subs.txt -o logs/09-vhost-fuzz.json

  # alimentar o /etc/hosts direto (a saída silenciosa é só o nome)
  vhostfuzz -ip 172.20.11.152 -domain alvo-b.lab -w subs.txt -s | \
      xargs -r ctf-host add 172.20.11.152

  # NDJSON para o motor (ou para o jq)
  vhostfuzz -ip 172.20.11.152 -domain alvo-b.lab -w subs.txt -json | jq -c .
`, version)
}

func die(format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	fmt.Fprintln(os.Stderr, "vhostfuzz: "+msg)
	fmt.Fprintln(os.Stderr, `tente "vhostfuzz -h"`)
	emitEnd(false, msg)
	os.Exit(2)
}

func parseArgs(argv []string) *options {
	o := &options{scheme: "http", threads: 40, timeout: 10 * time.Second, outFormat: "json"}
	o.cmdline = "vhostfuzz " + strings.Join(argv, " ")
	next := func(i *int, name string) string {
		if *i+1 >= len(argv) {
			die("a opção %s exige um valor", name)
		}
		*i++
		return argv[*i]
	}
	for i := 0; i < len(argv); i++ {
		switch a := argv[i]; a {
		case "-h", "--help":
			usage()
			os.Exit(0)
		case "-ip":
			o.ip = next(&i, a)
		case "-domain", "-d":
			o.domain = next(&i, a)
		case "-u":
			o.url = next(&i, a)
		case "-H":
			o.headers = append(o.headers, next(&i, a))
		case "-scheme":
			o.scheme = next(&i, a)
		case "-port":
			o.port = next(&i, a)
		case "-w":
			o.wordlists = append(o.wordlists, next(&i, a))
		case "-t":
			o.threads, _ = strconv.Atoi(next(&i, a))
		case "-rate":
			o.rate, _ = strconv.Atoi(next(&i, a))
		case "-timeout":
			v, _ := strconv.Atoi(next(&i, a))
			o.timeout = time.Duration(v) * time.Second
		case "-r":
			o.follow = true
		case "-s", "-silent":
			o.silent = true
		case "-v":
			o.verbose = true
		case "-ctf-host", "-hosts":
			o.printHosts = true
		case "-json", "--json":
			o.jsonOut = true
		case "-no-baseline":
			o.noBaseline = true
		case "-mc":
			o.mc = parseIntSet(next(&i, a))
		case "-fc":
			o.fc = parseIntSet(next(&i, a))
		case "-fs":
			o.fs = parseIntSet(next(&i, a))
		case "-fw":
			o.fw = parseIntSet(next(&i, a))
		case "-fl":
			o.fl = parseIntSet(next(&i, a))
		case "-o":
			o.outFile = next(&i, a)
		case "-of":
			o.outFormat = next(&i, a)
		case "-c", "-noninteractive", "-ic":
		default:
			die("opção desconhecida: %s", a)
		}
	}
	if len(o.wordlists) == 0 {
		usage()
		fmt.Fprintln(os.Stderr, "\nvhostfuzz: falta -w")
		os.Exit(2)
	}

	if o.url == "" {
		if o.ip == "" || o.domain == "" {
			usage()
			fmt.Fprintln(os.Stderr, "\nvhostfuzz: informe -u (+ -H \"Host: FUZZ...\") ou -ip e -domain")
			os.Exit(2)
		}
		if o.port == "" {
			o.port = map[string]string{"http": "80", "https": "443"}[o.scheme]
			if o.port == "" {
				o.port = "80"
			}
		}
		o.url = fmt.Sprintf("%s://%s:%s/", o.scheme, o.ip, o.port)
		o.hostTmpl = "FUZZ." + strings.TrimPrefix(o.domain, ".")
	} else {
		for _, h := range o.headers {
			k, v, ok := strings.Cut(h, ":")
			if ok && strings.EqualFold(strings.TrimSpace(k), "Host") && strings.Contains(v, "FUZZ") {
				o.hostTmpl = strings.TrimSpace(v)
			}
		}
		if o.hostTmpl == "" {
			die("com -u é preciso um -H \"Host: FUZZ.dominio\" contendo FUZZ")
		}
		if o.ip == "" {
			if u := strings.SplitN(strings.TrimPrefix(strings.TrimPrefix(o.url, "http://"), "https://"), "/", 2)[0]; u != "" {
				o.ip = strings.SplitN(u, ":", 2)[0]
			}
		}
	}
	if o.threads < 1 {
		o.threads = 1
	}
	return o
}

type signature struct {
	status  int
	length  int
	nlength int
	words   int
	lines   int
	hash    string
}

func normalizeBody(b []byte, host string) []byte {
	b = stripHost(b, host)
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c >= '0' && c <= '9' {
			continue
		}
		out = append(out, c)
	}
	return out
}

func stripHost(b []byte, host string) []byte {
	if host == "" {
		return b
	}
	return bytes.ReplaceAll(bytes.ToLower(b), []byte(strings.ToLower(host)), nil)
}

func sigOf(status int, body []byte, host string) signature {
	norm := normalizeBody(body, host)
	h := sha1.Sum(norm)
	return signature{
		status:  status,
		length:  len(body),
		nlength: len(stripHost(body, host)),
		words:   len(bytes.Fields(body)),
		lines:   bytes.Count(body, []byte("\n")) + 1,
		hash:    hex.EncodeToString(h[:]),
	}
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func titleOf(body []byte) string {
	m := titleRe.FindSubmatch(body)
	if m == nil {
		return ""
	}
	t := strings.Join(strings.Fields(string(m[1])), " ")
	if len(t) > 60 {
		t = t[:60]
	}
	return t
}

type fuzzer struct {
	o        *options
	client   *http.Client
	baseline []signature
	hits     []vhostHit
	mu       sync.Mutex
	done     int64
	errs     int64
	start    time.Time
}

func (f *fuzzer) probe(ctx context.Context, host string) (signature, *vhostHit, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", f.o.url, nil)
	if err != nil {
		return signature{}, nil, err
	}
	req.Host = host
	req.Header.Set("User-Agent", "vhostfuzz/"+version)
	req.Header.Set("Accept", "*/*")
	for _, h := range f.o.headers {
		k, v, ok := strings.Cut(h, ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if strings.EqualFold(k, "Host") {
			continue
		}
		req.Header.Set(k, v)
	}
	t0 := time.Now()
	resp, err := f.client.Do(req)
	if err != nil {
		return signature{}, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return signature{}, nil, err
	}
	sig := sigOf(resp.StatusCode, body, host)
	return sig, &vhostHit{
		Vhost: host, Status: resp.StatusCode, Length: sig.length, Words: sig.words,
		Lines: sig.lines, Title: titleOf(body), Redirect: resp.Header.Get("Location"),
		Server: resp.Header.Get("Server"), Duration: time.Since(t0).Nanoseconds(),
		simRef: SimHash(body),
	}, nil
}

func (f *fuzzer) calibrate(ctx context.Context) {
	probes := []string{"vhostfuzz-nao-existe-a1b2", "zz9-inexistente-c3d4", "nope-e5f6-vhostfuzz"}
	for _, p := range probes {
		host := strings.ReplaceAll(f.o.hostTmpl, "FUZZ", p)
		sig, _, err := f.probe(ctx, host)
		if err != nil {
			continue
		}
		f.baseline = append(f.baseline, sig)
	}
	if len(f.baseline) == 0 {
		fmt.Fprintln(os.Stderr, "[!] baseline não pôde ser calculada (host não respondeu); seguindo sem ela")
		return
	}
	if len(f.baseline) >= 2 {
		crusIguais, normIguais := true, true
		for _, b := range f.baseline[1:] {
			if b.length != f.baseline[0].length {
				crusIguais = false
			}
			if b.nlength != f.baseline[0].nlength {
				normIguais = false
			}
		}
		if !crusIguais && normIguais {
			const msg = "o alvo devolve o nome pedido DENTRO do corpo (catch-all): " +
				"a baseline passou a ser calculada sobre o corpo SEM o nome"
			fmt.Fprintf(os.Stderr, "[!] %s\n", msg)
			emit("log", ev{"msg": msg, "nivel": "aviso", "reflete_host": true})
		}
	}
	if !f.o.silent {
		b := f.baseline[0]
		fmt.Fprintf(os.Stderr, "[*] baseline: status %d, size %d (normalizado %d), words %d, lines %d\n",
			b.status, b.length, b.nlength, b.words, b.lines)
	}
}

func (f *fuzzer) isBaseline(s signature) bool {
	for _, b := range f.baseline {
		if b.hash == s.hash && b.status == s.status {
			return true
		}
		if b.status == s.status && b.words == s.words && b.lines == s.lines {
			diff := b.nlength - s.nlength
			if diff < 0 {
				diff = -diff
			}
			if b.nlength == 0 || float64(diff)/float64(b.nlength) < 0.02 {
				return true
			}
		}
	}
	return false
}

func (f *fuzzer) accept(s signature) bool {
	o := f.o
	if !o.mc.empty() && !o.mc.has(s.status) {
		return false
	}
	if o.fc.has(s.status) || o.fs.has(s.length) || o.fw.has(s.words) || o.fl.has(s.lines) {
		return false
	}
	if !o.noBaseline && f.isBaseline(s) {
		return false
	}
	return true
}

func loadWords(paths []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, path := range paths {
		fh, err := os.Open(path)
		if err != nil {
			die("wordlist: %v", err)
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			w := strings.TrimSpace(sc.Text())
			if w == "" || strings.HasPrefix(w, "#") || seen[w] {
				continue
			}
			seen[w] = true
			out = append(out, w)
		}
		erroLeitura := sc.Err()
		fh.Close()
		if erroLeitura != nil {
			die("lendo wordlist %s: %v", path, erroLeitura)
		}
	}
	return out
}

func main() {
	o := parseArgs(os.Args[1:])
	if o.jsonOut {
		jsonOut = true
		jsonW = bufio.NewWriter(os.Stdout)
		jsonEnc = json.NewEncoder(jsonW)
	}
	jsonStart = time.Now()
	emitBegin(os.Args[1:])

	words := loadWords(o.wordlists)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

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
	client := &http.Client{Transport: tr, Timeout: o.timeout}
	if !o.follow {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	f := &fuzzer{o: o, client: client, start: time.Now()}

	if !o.silent {
		fmt.Fprintf(os.Stderr, "vhostfuzz %s :: %s :: Host %s :: %d palavras :: %d threads\n",
			version, o.url, o.hostTmpl, len(words), o.threads)
	}
	if !o.noBaseline {
		f.calibrate(ctx)
	}

	jobs := make(chan string, o.threads*2)
	var wg sync.WaitGroup
	var limiter <-chan time.Time
	if o.rate > 0 {
		t := time.NewTicker(time.Second / time.Duration(o.rate))
		defer t.Stop()
		limiter = t.C
	}
	for i := 0; i < o.threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for w := range jobs {
				if ctx.Err() != nil {
					return
				}
				host := strings.ReplaceAll(o.hostTmpl, "FUZZ", w)
				sig, h, err := f.probe(ctx, host)
				atomic.AddInt64(&f.done, 1)
				if err != nil {
					atomic.AddInt64(&f.errs, 1)
					continue
				}
				if !f.accept(sig) {
					if o.verbose {
						fmt.Fprintf(os.Stderr, "    [-] %-40s status %d size %d (baseline)\n", host, sig.status, sig.length)
					}
					continue
				}
				h.Word = w
				f.mu.Lock()
				f.hits = append(f.hits, *h)
				f.mu.Unlock()
				f.report(h)
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, w := range words {
			if limiter != nil {
				select {
				case <-limiter:
				case <-ctx.Done():
					return
				}
			}
			select {
			case jobs <- w:
			case <-ctx.Done():
				return
			}
		}
	}()

	if !o.silent {
		stop := make(chan struct{})
		go func() {
			t := time.NewTicker(time.Second)
			defer t.Stop()
			for {
				select {
				case <-t.C:
					d := atomic.LoadInt64(&f.done)
					el := time.Since(f.start)
					fmt.Fprintf(os.Stderr, "\r:: Progress: [%d/%d] :: %.0f req/sec :: [%s] :: Errors: %d ::  ",
						d, len(words), float64(d)/el.Seconds(), el.Truncate(time.Second), atomic.LoadInt64(&f.errs))
				case <-stop:
					fmt.Fprintf(os.Stderr, "\r%s\r", strings.Repeat(" ", 100))
					return
				}
			}
		}()
		wg.Wait()
		close(stop)
	} else {
		wg.Wait()
	}

	sort.Slice(f.hits, func(i, j int) bool { return f.hits[i].Vhost < f.hits[j].Vhost })
	if !o.silent {
		fmt.Fprintf(os.Stderr, "[*] %d vhost(s) em %.1fs (%d erros)\n",
			len(f.hits), time.Since(f.start).Seconds(), f.errs)
	}
	if !jsonOut && o.printHosts && len(f.hits) > 0 {
		var names []string
		for _, h := range f.hits {
			names = append(names, h.Vhost)
		}
		ip := o.ip
		if ip == "" {
			ip = "<ip>"
		}
		fmt.Printf("\n# registre os vhosts (nunca edite /etc/hosts na mão):\nctf-host add %s %s\n",
			ip, strings.Join(names, " "))
	}
	if o.outFile != "" {
		if err := writeOut(o, f.hits); err != nil {
			fmt.Fprintf(os.Stderr, "[!] gravando %s: %v\n", o.outFile, err)
			emitEnd(false, fmt.Sprintf("gravando %s: %v", o.outFile, err))
			os.Exit(1)
		}
	}
	done, errs := atomic.LoadInt64(&f.done), atomic.LoadInt64(&f.errs)
	switch {
	case ctx.Err() != nil:
		emitEnd(false, "interrompido por sinal antes de terminar a wordlist")
	case errs > 0 && errs == done:
		emitEnd(false, fmt.Sprintf("as %d requisições falharam; alvo não respondeu", errs))
	default:
		emitEnd(true, "")
	}
}

func (f *fuzzer) report(h *vhostHit) {
	if jsonOut {
		e := ev{
			"vhost":  h.Vhost,
			"status": h.Status,
			"len":    h.Length,
			"words":  h.Words,
			"lines":  h.Lines,
			"sim":    SimHashHex(h.simRef),
			"ms":     time.Duration(h.Duration).Milliseconds(),
		}
		if f.o.ip != "" {
			e["ip"] = f.o.ip
		}
		if h.Title != "" {
			e["title"] = h.Title
		}
		if h.Server != "" {
			e["server"] = h.Server
		}
		emit("vhost", e)
		return
	}
	if f.o.silent {
		fmt.Println(h.Vhost)
		return
	}
	extra := ""
	if h.Title != "" {
		extra = fmt.Sprintf(" title=%q", h.Title)
	}
	if h.Redirect != "" {
		extra += " -> " + h.Redirect
	}
	fmt.Printf("%-45s [Status: %d, Size: %d, Words: %d, Lines: %d]%s\n",
		h.Vhost, h.Status, h.Length, h.Words, h.Lines, extra)
}

func writeOut(o *options, hits []vhostHit) error {
	fh, err := os.Create(o.outFile)
	if err != nil {
		return err
	}
	defer fh.Close()
	if strings.ToLower(o.outFormat) == "txt" {
		for _, h := range hits {
			fmt.Fprintf(fh, "%s\t%d\t%d\t%s\n", h.Vhost, h.Status, h.Length, h.Title)
		}
		return nil
	}
	enc := json.NewEncoder(fh)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{
		"commandline": o.cmdline,
		"time":        time.Now().Format(time.RFC3339),
		"target":      o.url,
		"host_tmpl":   o.hostTmpl,
		"results":     hits,
	})
}
