package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	version   = "1.0"
	toolName  = "vhostprobe"
	userAgent = "vhostprobe/" + version
	maxBody   = 512 << 10

	simSameThreshold = 6
)

type ev map[string]any

var (
	jsonOut bool
	jsonMu  sync.Mutex
	jsonW   *bufio.Writer
	jsonN   int
)

func emit(kind string, fields ev) {
	if !jsonOut {
		return
	}
	jsonMu.Lock()
	defer jsonMu.Unlock()
	fields["kind"] = kind
	fields["tool"] = toolName
	b, err := json.Marshal(fields)
	if err != nil {
		return
	}
	jsonW.Write(b)
	jsonW.WriteByte('\n')
	jsonW.Flush()
	if kind != "begin" && kind != "end" && kind != "log" {
		jsonN++
	}
}

func progress(format string, a ...any) {
	if jsonOut {
		fmt.Fprintf(os.Stderr, format, a...)
	} else {
		fmt.Fprintf(os.Stdout, format, a...)
	}
}

func logEvent(lvl, msg string) {
	emit("log", ev{"lvl": lvl, "msg": msg})
}

type probeResult struct {
	Vhost        string
	Status       int
	Len          int
	Words        int
	Lines        int
	Title        string
	Server       string
	Sim          uint64
	HasSim       bool
	Redirect     string
	RedirectHost string
	MS           int64
	Verdict      string
	Hamming      int
	Err          string
}

type baseline struct {
	Status       int
	Title        string
	Sim          uint64
	HasSim       bool
	Len          int
	RedirectHost string
	Err          string
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
var wsRe = regexp.MustCompile(`\s+`)

func extractTitle(body []byte) string {
	m := titleRe.FindSubmatch(body)
	if m == nil {
		return ""
	}
	t := strings.TrimSpace(wsRe.ReplaceAllString(string(m[1]), " "))
	if len(t) > 200 {
		t = t[:200]
	}
	return t
}

func hostOf(location string) string {
	location = strings.TrimSpace(location)
	if location == "" {
		return ""
	}
	u, err := url.Parse(location)
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func newClient(baseIP string, port int, timeout time.Duration, insecure bool) *http.Client {
	dialer := &net.Dialer{Timeout: timeout}
	addr := net.JoinHostPort(baseIP, strconv.Itoa(port))
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: insecure},
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func probe(client *http.Client, scheme, vhost string, port int, extra http.Header) probeResult {
	r := probeResult{Vhost: vhost}
	target := scheme + "://" + net.JoinHostPort(vhost, strconv.Itoa(port)) + "/"
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		r.Verdict, r.Err = "error", err.Error()
		return r
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "*/*")
	for k, vs := range extra {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	start := time.Now()
	resp, err := client.Do(req)
	r.MS = time.Since(start).Milliseconds()
	if err != nil {
		r.Verdict, r.Err = "error", err.Error()
		return r
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	r.Status = resp.StatusCode
	r.Len = len(body)
	r.Server = resp.Header.Get("Server")
	r.Redirect = resp.Header.Get("Location")
	r.RedirectHost = hostOf(r.Redirect)
	r.Title = extractTitle(body)
	r.Words = len(bytes.Fields(body))
	r.Lines = bytes.Count(body, []byte{'\n'}) + 1
	r.Sim = SimHash(body)
	r.HasSim = true
	return r
}

func classify(r *probeResult, base baseline, ipHost string) {
	if r.Verdict == "error" {
		r.Hamming = -1
		return
	}
	if r.Status >= 300 && r.Status < 400 && r.Redirect != "" {
		switch {
		case r.RedirectHost == "" || eqHost(r.RedirectHost, r.Vhost):
			r.Verdict, r.Hamming = "distinct", -1
		case eqHost(r.RedirectHost, ipHost):
			r.Verdict, r.Hamming = "default", -1
		default:
			r.Verdict, r.Hamming = "fallback", -1
		}
		return
	}
	ham := -1
	if base.HasSim && r.HasSim {
		ham = Hamming(r.Sim, base.Sim)
	}
	r.Hamming = ham
	if base.Err != "" || !base.HasSim {
		r.Verdict = "distinct"
		return
	}
	sameStatus := r.Status == base.Status
	sameTitle := strings.EqualFold(strings.TrimSpace(r.Title), strings.TrimSpace(base.Title))
	closeBody := ham >= 0 && ham <= simSameThreshold
	if sameStatus && sameTitle && closeBody {
		r.Verdict = "default"
		return
	}
	r.Verdict = "distinct"
}

func eqHost(a, b string) bool {
	a = strings.ToLower(strings.TrimSpace(a))
	b = strings.ToLower(strings.TrimSpace(b))
	if h, _, err := net.SplitHostPort(a); err == nil {
		a = h
	}
	if h, _, err := net.SplitHostPort(b); err == nil {
		b = h
	}
	return a == b
}

func verdictText(v string) string {
	switch v {
	case "distinct":
		return "backend próprio (superfície real)"
	case "default":
		return "== catch-all (Host provado enviado; sem superfície própria)"
	case "fallback":
		return "301/302 p/ outro nome = caiu no default_server (INCONCLUSIVO)"
	case "error":
		return "falha de requisição (inconclusivo)"
	}
	return v
}

func loadVhosts(csv, file, domain string) ([]string, error) {
	var raw []string
	for _, s := range strings.Split(csv, ",") {
		if s = strings.TrimSpace(s); s != "" {
			raw = append(raw, s)
		}
	}
	if file != "" {
		f, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			raw = append(raw, line)
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, v := range raw {
		v = strings.ToLower(strings.TrimSpace(v))
		v = strings.TrimSuffix(v, ".")
		if v == "" {
			continue
		}
		if domain != "" && !strings.Contains(v, ".") {
			v = v + "." + domain
		}
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out, nil
}

func main() {
	var (
		ipFlag    = flag.String("ip", "", "IP (ou host) base onde conectar — obrigatório, salvo com -u")
		urlFlag   = flag.String("u", "", "URL base (ex.: https://10.0.0.5[:porta]); define scheme/porta/IP")
		vhostsCSV = flag.String("vhosts", "", "nomes de vhost separados por vírgula")
		wordlist  = flag.String("w", "", "arquivo com um vhost por linha (# = comentário)")
		domain    = flag.String("domain", "", "domínio base: entradas sem ponto viram <entrada>.<domínio>")
		scheme    = flag.String("scheme", "http", "http | https (ignorado se -u trouxer scheme)")
		portFlag  = flag.Int("port", 0, "porta (0 = 80 p/ http, 443 p/ https, ou a de -u)")
		timeout   = flag.Duration("timeout", 10*time.Second, "timeout por requisição")
		insecure  = flag.Bool("k", false, "não validar certificado TLS (labs com cert self-signed)")
		extraHdr  = headerFlag{}
		jsonFlag  = flag.Bool("json", false, "saída NDJSON no stdout (contrato EVENTOS.md)")
		showVer   = flag.Bool("version", false, "imprime a versão e sai")
	)
	flag.Var(&extraHdr, "H", "header extra 'Nome: valor' (repetível)")
	flag.Parse()

	if *showVer {
		fmt.Println(toolName, version)
		return
	}

	jsonOut = *jsonFlag
	jsonW = bufio.NewWriter(os.Stdout)
	defer jsonW.Flush()

	sch := strings.ToLower(*scheme)
	ip := strings.TrimSpace(*ipFlag)
	port := *portFlag
	if *urlFlag != "" {
		u, err := url.Parse(*urlFlag)
		if err != nil || u.Host == "" {
			usageErr("-u inválido: %v", err)
		}
		sch = strings.ToLower(u.Scheme)
		if ip == "" {
			ip = u.Hostname()
		}
		if port == 0 {
			if p := u.Port(); p != "" {
				port, _ = strconv.Atoi(p)
			}
		}
	}
	if sch != "http" && sch != "https" {
		usageErr("scheme inválido %q (use http ou https)", sch)
	}
	if ip == "" {
		usageErr("faltou o IP base: passe -ip ou -u")
	}
	if port == 0 {
		if sch == "https" {
			port = 443
		} else {
			port = 80
		}
	}

	vhosts, err := loadVhosts(*vhostsCSV, *wordlist, strings.ToLower(strings.TrimSpace(*domain)))
	if err != nil {
		usageErr("lista de vhosts: %v", err)
	}
	if len(vhosts) == 0 {
		usageErr("nenhum vhost para sondar: passe -vhosts e/ou -w")
	}

	argv := os.Args[1:]
	emit("begin", ev{"v": 1, "argv": argv, "start": time.Now().UTC().Format(time.RFC3339)})
	startAll := time.Now()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	client := newClient(ip, port, *timeout, *insecure)
	hdr := http.Header(extraHdr)

	bogus := "vhostprobe-nonexistent-" + strconv.FormatInt(startAll.UnixNano()%1000000, 10) + ".invalid"
	br := probe(client, sch, bogus, port, hdr)
	base := baseline{
		Status: br.Status, Title: br.Title, Sim: br.Sim, HasSim: br.HasSim,
		Len: br.Len, RedirectHost: br.RedirectHost, Err: br.Err,
	}
	if br.Err != "" {
		progress("baseline (Host inexistente %q): FALHOU: %s — sem catch-all p/ comparar; vereditos \"default\" ficam indisponíveis\n", bogus, br.Err)
		logEvent("warn", "baseline do catch-all falhou: "+br.Err)
	} else {
		detail := ""
		if base.RedirectHost != "" {
			detail = " -> " + br.Redirect
		}
		progress("baseline (Host inexistente → default_server): status=%d len=%d title=%q%s\n", base.Status, base.Len, base.Title, detail)
		logEvent("info", fmt.Sprintf("baseline default_server: status=%d len=%d sim=%s", base.Status, base.Len, SimHashHex(base.Sim)))
	}

	if !jsonOut {
		fmt.Printf("\nsondando %d vhost(s) em %s://%s:%d (conexão sempre no IP base, Host+SNI = nome)\n\n", len(vhosts), sch, ip, port)
		fmt.Printf("%-34s %-7s %-9s %-9s %s\n", "VHOST", "STATUS", "LEN", "VEREDITO", "DETALHE")
	}

	var distinct, def, fallback, errs int
	for _, vh := range vhosts {
		select {
		case <-ctx.Done():
			progress("interrompido\n")
			emit("end", ev{"ok": false, "count": jsonN, "dur_ms": time.Since(startAll).Milliseconds(), "err": "interrompido"})
			jsonW.Flush()
			os.Exit(130)
		default:
		}
		r := probe(client, sch, vh, port, hdr)
		classify(&r, base, ip)
		switch r.Verdict {
		case "distinct":
			distinct++
		case "default":
			def++
		case "fallback":
			fallback++
		default:
			errs++
		}
		emitVhost(ip, r)
		if !jsonOut {
			detail := verdictText(r.Verdict)
			switch {
			case r.Verdict == "error":
				detail = "falha: " + r.Err
			case r.Verdict == "fallback":
				detail = "-> " + firstNonEmpty(r.RedirectHost, r.Redirect) + " (default_server; INCONCLUSIVO)"
			case r.Verdict == "distinct" && r.Server != "":
				detail = fmt.Sprintf("backend próprio (ham=%s, server=%s)", hamStr(r.Hamming), r.Server)
			case r.Verdict == "distinct":
				detail = fmt.Sprintf("backend próprio (ham=%s)", hamStr(r.Hamming))
			}
			title := r.Title
			if len(title) > 0 {
				title = "  “" + title + "”"
			}
			fmt.Printf("%-34s %-7s %-9d %-9s %s%s\n", trunc(vh, 34), statusStr(r), r.Len, r.Verdict, detail, title)
		}
	}

	if !jsonOut {
		fmt.Printf("\nresumo: %d distinct · %d default · %d fallback(inconclusivo) · %d erro\n", distinct, def, fallback, errs)
		if fallback > 0 {
			fmt.Printf("atenção: %d vhost(s) caíram no default_server (301/302 p/ outro nome). NÃO são refutados — re-teste por outro caminho (DNS/SNI, outra porta) antes de descartar.\n", fallback)
		}
	}
	emit("end", ev{"ok": true, "count": jsonN, "dur_ms": time.Since(startAll).Milliseconds(),
		"distinct": distinct, "default": def, "fallback": fallback, "errors": errs})
	jsonW.Flush()
}

func emitVhost(ip string, r probeResult) {
	f := ev{
		"ip": ip, "vhost": r.Vhost, "status": r.Status, "len": r.Len,
		"verdict": r.Verdict, "ms": r.MS,
	}
	if r.Words > 0 {
		f["words"] = r.Words
	}
	if r.Lines > 0 {
		f["lines"] = r.Lines
	}
	if r.Title != "" {
		f["title"] = r.Title
	}
	if r.Server != "" {
		f["server"] = r.Server
	}
	if r.HasSim {
		f["sim"] = SimHashHex(r.Sim)
	}
	if r.Redirect != "" {
		f["redirect"] = r.Redirect
	}
	if r.Hamming >= 0 {
		f["hamming"] = r.Hamming
	}
	if r.Verdict == "fallback" || r.Verdict == "error" {
		f["inconclusive"] = true
	}
	if r.Verdict == "distinct" {
		f["distinct"] = true
	}
	if r.Err != "" {
		f["err"] = r.Err
	}
	emit("vhost", f)
}

func statusStr(r probeResult) string {
	if r.Verdict == "error" {
		return "-"
	}
	return strconv.Itoa(r.Status)
}

func hamStr(h int) string {
	if h < 0 {
		return "n/a"
	}
	return strconv.Itoa(h)
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 1 {
		return s[:n]
	}
	return s[:n-1] + "…"
}

func usageErr(format string, a ...any) {
	fmt.Fprintf(os.Stderr, toolName+": "+format+"\n\n", a...)
	flag.Usage()
	os.Exit(2)
}

type headerFlag http.Header

func (h headerFlag) String() string { return "" }
func (h headerFlag) Set(v string) error {
	i := strings.IndexByte(v, ':')
	if i < 0 {
		return fmt.Errorf("header sem ':' (use 'Nome: valor'): %q", v)
	}
	name := strings.TrimSpace(v[:i])
	val := strings.TrimSpace(v[i+1:])
	if name == "" {
		return fmt.Errorf("header com nome vazio: %q", v)
	}
	http.Header(h).Add(name, val)
	return nil
}
