package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const version = "1.0"

const toolName = "portscan"

type options struct {
	targets     []string
	ports       []int
	concurrency int
	timeout     time.Duration
	retries     int
	minRate     int
	openOnly    bool
	banner      bool
	verbose     bool
	verify      bool
	jsonOut     bool
	outNormal   string
	outGrep     string
	outJSON     string
	ignored     []string
}

type ev map[string]any

var (
	jsonOut   bool
	jsonMu    sync.Mutex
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
	if fields == nil {
		fields = ev{}
	}
	fields["kind"] = kind
	fields["tool"] = toolName
	jsonMu.Lock()
	defer jsonMu.Unlock()
	switch kind {
	case "begin", "log":
	case "end":
		fields["count"] = jsonN
	default:
		jsonN++
	}
	jsonEnc.Encode(fields)
}

func emitBegin(argv []string) {
	if !jsonOut {
		return
	}
	jsonStart = time.Now()
	jsonBegun = true
	if argv == nil {
		argv = []string{}
	}
	emit("begin", ev{"v": 1, "argv": argv, "start": jsonStart.UTC().Format(time.RFC3339)})
}

func emitEnd(ok bool, errMsg string) {
	if !jsonOut || jsonEnded {
		return
	}
	jsonEnded = true
	f := ev{"ok": ok, "dur_ms": time.Since(jsonStart).Milliseconds()}
	if errMsg != "" {
		f["err"] = errMsg
	}
	emit("end", f)
}

func emitPort(r result) {
	if !jsonOut {
		return
	}
	f := ev{"host": r.Host, "port": r.Port, "proto": "tcp", "state": r.State}
	if r.Service != "" && r.Service != "unknown" {
		f["service"] = r.Service
	}
	if r.Banner != "" {
		f["banner"] = r.Banner
	}
	emit("port", f)
}

func emitHost(target string) {
	if !jsonOut {
		return
	}
	if net.ParseIP(target) != nil {
		emit("host", ev{"ip": target, "source": toolName})
		return
	}
	ip := resolveIPv4(target)
	if ip == "" {
		emit("log", ev{"lvl": "warn", "msg": "sem IP resolvido para " + target + ": evento host omitido"})
		return
	}
	emit("host", ev{"ip": ip, "name": target, "source": toolName})
}

func resolveIPv4(name string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, name)
	if err != nil || len(addrs) == 0 {
		return ""
	}
	for _, a := range addrs {
		if v4 := a.IP.To4(); v4 != nil {
			return v4.String()
		}
	}
	return addrs[0].IP.String()
}

type result struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	State   string `json:"state"`
	Service string `json:"service"`
	Banner  string `json:"banner,omitempty"`
}

func usage() {
	fmt.Fprintf(os.Stderr, `portscan %s — scanner TCP connect paralelo (substituto de nmap -sT)

USO
  portscan [opções] <alvo> [alvo...]

ALVO
  IP (172.20.2.67), hostname (dc01.corp-a.lab) ou CIDR (172.20.2.0/24).

OPÇÕES (nomes iguais aos do nmap sempre que existe equivalente)
  -p <spec>        portas: "-" ou "all" = 1-65535; "1-1000"; "80,443,8080"; "T:80,U:53"
  -p-              atalho para todas as 65535 portas TCP        (padrão: top 1000)
  --top-ports N    N portas mais comuns
  -Pn              não faz host discovery (padrão; aceito para compatibilidade)
  -sT              TCP connect scan (o único modo suportado; padrão)
  -sV              lê banner / faz probe HTTP nas portas abertas (padrão: desligado)
  -T<0-5>          template de tempo: 0/1 lento .. 5 agressivo     (padrão: -T3)
  --min-rate N     ritmo mínimo de pacotes/s (ajusta paralelismo)  (padrão: 0 = auto)
  -c N             concorrência explícita; sobrepõe -T/--min-rate  (padrão: por -T)
  --max-retries N  novas tentativas por porta sem resposta         (padrão: 2)
  --timeout D      timeout por tentativa de conexão                (padrão: por -T)
  --open           imprime só portas abertas                       (padrão: desligado)
  --verify         re-testa devagar as portas sem resposta (contra "scan rápido mente")
  -iL <arquivo>    lê alvos de arquivo (um por linha)
  -oN <arquivo>    salva a saída normal (mesmo formato do stdout)
  -oG <arquivo>    salva saída grepável (Host: IP Ports: 80/open/tcp//http///)
  -oJ <arquivo>    salva os resultados em JSON
  -v               verboso: mostra progresso em stderr
  -json            emite eventos NDJSON em stdout (contrato do motor)
  -h, --help       esta ajuda

SAÍDA
  Resultado em stdout no formato do nmap (PORT/STATE/SERVICE) + uma linha final
  "# open: 22,80,445" pronta para colar num próximo "-p".
  Progresso e avisos vão para stderr, então "portscan ... | grep open" continua limpo.
  Com -json o stdout vira NDJSON (um evento por linha, em streaming: begin, port
  por porta aberta, host por alvo vivo, end) e o texto legível some do stdout —
  o progresso continua em stderr e -oN/-oG/-oJ continuam gravando igual.

EXEMPLOS
  # varredura completa, do jeito que o playbook manda (equivalente 1:1 ao nmap)
  portscan -Pn -sT -p- --min-rate 3000 -T4 -oN logs/01-nmap-fullports.txt 172.20.2.67

  # portas de AD com banner, saída só das abertas
  portscan -p 53,88,135,139,389,445,464,593,636,3268,3269,3389,5985,9389 -sV --open 172.20.2.67

  # re-scan lento das que não responderam (heurística "a varredura rápida mente")
  portscan -p- --min-rate 400 -T3 --max-retries 4 --verify -oN logs/51-slow-full.txt 172.20.11.5

  # sweep de rede inteira só nas portas web
  portscan -p 80,443,8000,8080,8443 --open 172.20.2.0/24

  # alimentando o motor: NDJSON em stdout, progresso em stderr
  portscan -p 80,443,8080 -sV -json 172.20.2.67 | jq -c .
`, version)
}

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "portscan: "+format+"\n", a...)
	fmt.Fprintln(os.Stderr, `tente "portscan -h"`)
	if jsonBegun {
		emitEnd(false, fmt.Sprintf(format, a...))
	}
	os.Exit(2)
}

func parseArgs(argv []string) *options {
	o := &options{retries: 2, timeout: 0, concurrency: 0}
	timing := 3
	portSpec := ""
	topPorts := 0
	var targetFile string

	next := func(i *int, name string) string {
		if *i+1 >= len(argv) {
			die("a opção %s exige um valor", name)
		}
		*i++
		return argv[*i]
	}

	for i := 0; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "-h" || a == "--help":
			usage()
			os.Exit(0)
		case a == "-p-" || a == "-p--":
			portSpec = "-"
		case a == "-p":
			portSpec = next(&i, "-p")
		case strings.HasPrefix(a, "-p") && len(a) > 2 && (a[2] >= '0' && a[2] <= '9' || a[2] == 'T' || a[2] == 'U'):
			portSpec = a[2:]
		case a == "--top-ports":
			topPorts, _ = strconv.Atoi(next(&i, "--top-ports"))
		case a == "-Pn" || a == "-n" || a == "-sT" || a == "--disable-arp-ping":
		case a == "-sV" || a == "--version-light" || a == "-sVC":
			o.banner = true
		case a == "-sC" || a == "-A" || a == "-O" || a == "-sS" || a == "-sU" || a == "--script":
			o.ignored = append(o.ignored, a)
			if a == "--script" {
				next(&i, "--script")
			}
		case strings.HasPrefix(a, "-T") && len(a) == 3:
			timing, _ = strconv.Atoi(a[2:])
		case a == "--min-rate" || a == "--max-rate":
			v, _ := strconv.Atoi(next(&i, a))
			if a == "--min-rate" {
				o.minRate = v
			}
		case a == "-c" || a == "--concurrency":
			o.concurrency, _ = strconv.Atoi(next(&i, a))
		case a == "--max-retries":
			o.retries, _ = strconv.Atoi(next(&i, a))
		case a == "--timeout" || a == "--host-timeout" || a == "--max-rtt-timeout":
			d, err := time.ParseDuration(next(&i, a))
			if err != nil {
				die("timeout inválido: %v", err)
			}
			if a == "--timeout" {
				o.timeout = d
			}
		case a == "--open":
			o.openOnly = true
		case a == "--verify":
			o.verify = true
		case a == "-iL":
			targetFile = next(&i, "-iL")
		case a == "-oN" || a == "-oA":
			o.outNormal = next(&i, a)
		case a == "-oG":
			o.outGrep = next(&i, "-oG")
		case a == "-oJ" || a == "-oJSON":
			o.outJSON = next(&i, a)
		case a == "-v" || a == "-vv" || a == "--verbose":
			o.verbose = true
		case a == "-json" || a == "--json":
			o.jsonOut = true
		case strings.HasPrefix(a, "-"):
			die("opção desconhecida: %s", a)
		default:
			o.targets = append(o.targets, a)
		}
	}

	if targetFile != "" {
		data, err := os.ReadFile(targetFile)
		if err != nil {
			die("-iL: %v", err)
		}
		for _, l := range strings.Split(string(data), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				o.targets = append(o.targets, l)
			}
		}
	}
	if len(o.targets) == 0 {
		usage()
		fmt.Fprintln(os.Stderr, "\nportscan: nenhum alvo informado")
		os.Exit(2)
	}

	switch {
	case portSpec != "":
		o.ports = parsePorts(portSpec)
	case topPorts > 0:
		if topPorts > len(topPortList) {
			topPorts = len(topPortList)
		}
		o.ports = append([]int(nil), topPortList[:topPorts]...)
	default:
		o.ports = append([]int(nil), topPortList...)
	}
	if len(o.ports) == 0 {
		die("nenhuma porta válida em %q", portSpec)
	}

	defTimeout := []time.Duration{5 * time.Second, 5 * time.Second, 3 * time.Second,
		2 * time.Second, 1200 * time.Millisecond, 800 * time.Millisecond}[clamp(timing, 0, 5)]
	defConc := []int{1, 2, 20, 200, 600, 1200}[clamp(timing, 0, 5)]
	if o.timeout == 0 {
		o.timeout = defTimeout
	}
	if o.concurrency == 0 {
		o.concurrency = defConc
		if o.minRate > 0 {
			need := int(float64(o.minRate) * o.timeout.Seconds())
			if need > o.concurrency {
				o.concurrency = need
			}
		}
	}
	if o.concurrency > 4096 {
		o.concurrency = 4096
	}
	if o.retries < 0 {
		o.retries = 0
	}
	return o
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func parsePorts(spec string) []int {
	seen := map[int]bool{}
	var out []int
	add := func(p int) {
		if p >= 1 && p <= 65535 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if spec == "-" || spec == "all" {
		for p := 1; p <= 65535; p++ {
			add(p)
		}
		return out
	}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if len(part) > 2 && part[1] == ':' {
			if part[0] == 'U' || part[0] == 'u' {
				continue
			}
			part = part[2:]
		}
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			a, err1 := strconv.Atoi(strings.TrimSpace(lo))
			b, err2 := strconv.Atoi(strings.TrimSpace(hi))
			if lo == "" {
				a, err1 = 1, nil
			}
			if hi == "" {
				b, err2 = 65535, nil
			}
			if err1 != nil || err2 != nil {
				die("intervalo de portas inválido: %q", part)
			}
			for p := a; p <= b; p++ {
				add(p)
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil {
			die("porta inválida: %q", part)
		}
		add(p)
	}
	return out
}

func expandTargets(specs []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(h string) {
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	for _, s := range specs {
		if !strings.Contains(s, "/") {
			add(s)
			continue
		}
		ip, ipnet, err := net.ParseCIDR(s)
		if err != nil {
			die("CIDR inválido %q: %v", s, err)
		}
		if ip.To4() == nil {
			die("CIDR IPv6 não suportado: %s", s)
		}
		for cur := ip.Mask(ipnet.Mask).To4(); ipnet.Contains(cur); cur = nextIP(cur) {
			add(cur.String())
		}
	}
	return out
}

func nextIP(ip net.IP) net.IP {
	out := make(net.IP, len(ip))
	copy(out, ip)
	for i := len(out) - 1; i >= 0; i-- {
		out[i]++
		if out[i] != 0 {
			break
		}
	}
	return out
}

type job struct {
	host string
	port int
}

func scan(ctx context.Context, o *options, hosts []string, ports []int, rate int) (open []result, noResp []job) {
	jobs := make(chan job, o.concurrency*2)
	results := make(chan result, o.concurrency)
	var wg sync.WaitGroup
	var done int64
	total := int64(len(hosts) * len(ports))

	var tick <-chan time.Time
	if rate > 0 {
		iv := time.Second / time.Duration(rate)
		if iv < time.Microsecond {
			iv = time.Microsecond
		}
		t := time.NewTicker(iv)
		defer t.Stop()
		tick = t.C
	}

	dialer := &net.Dialer{Timeout: o.timeout}
	for w := 0; w < o.concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					return
				}
				st, banner := probe(ctx, dialer, o, j)
				atomic.AddInt64(&done, 1)
				if st != "closed" {
					results <- result{Host: j.host, Port: j.port, State: st,
						Service: serviceName(j.port), Banner: banner}
				}
			}
		}()
	}

	go func() {
		defer close(jobs)
		for _, h := range hosts {
			for _, p := range ports {
				if tick != nil {
					select {
					case <-tick:
					case <-ctx.Done():
						return
					}
				}
				select {
				case jobs <- job{h, p}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()

	go func() { wg.Wait(); close(results) }()

	if o.verbose {
		stop := make(chan struct{})
		defer close(stop)
		go func() {
			t := time.NewTicker(2 * time.Second)
			defer t.Stop()
			start := time.Now()
			for {
				select {
				case <-t.C:
					d := atomic.LoadInt64(&done)
					el := time.Since(start).Seconds()
					fmt.Fprintf(os.Stderr, "[*] %d/%d probes (%.0f/s, %.0f%%)\n",
						d, total, float64(d)/el, float64(d)*100/float64(total))
				case <-stop:
					return
				}
			}
		}()
	}

	for r := range results {
		if r.State == "open" {
			open = append(open, r)
			emitPort(r)
		} else {
			noResp = append(noResp, job{r.Host, r.Port})
		}
	}
	sort.Slice(open, func(i, j int) bool {
		if open[i].Host != open[j].Host {
			return open[i].Host < open[j].Host
		}
		return open[i].Port < open[j].Port
	})
	return open, noResp
}

func probe(ctx context.Context, d *net.Dialer, o *options, j job) (state, banner string) {
	addr := net.JoinHostPort(j.host, strconv.Itoa(j.port))
	for attempt := 0; attempt <= o.retries; attempt++ {
		c, err := d.DialContext(ctx, "tcp", addr)
		if err == nil {
			if o.banner {
				banner = grabBanner(c, j.port)
			}
			c.Close()
			return "open", banner
		}
		if isRefused(err) {
			return "closed", ""
		}
		if ctx.Err() != nil {
			return "closed", ""
		}
	}
	return "filtered", ""
}

func isRefused(err error) bool {
	var oe *net.OpError
	if !errorsAs(err, &oe) {
		return strings.Contains(err.Error(), "refused")
	}
	var se *os.SyscallError
	if errorsAs(oe.Err, &se) {
		return se.Err == syscall.ECONNREFUSED || se.Err == syscall.ECONNRESET
	}
	return strings.Contains(err.Error(), "refused")
}

func errorsAs(err error, target any) bool {
	switch t := target.(type) {
	case **net.OpError:
		for e := err; e != nil; {
			if v, ok := e.(*net.OpError); ok {
				*t = v
				return true
			}
			u, ok := e.(interface{ Unwrap() error })
			if !ok {
				return false
			}
			e = u.Unwrap()
		}
	case **os.SyscallError:
		for e := err; e != nil; {
			if v, ok := e.(*os.SyscallError); ok {
				*t = v
				return true
			}
			u, ok := e.(interface{ Unwrap() error })
			if !ok {
				return false
			}
			e = u.Unwrap()
		}
	}
	return false
}

func grabBanner(c net.Conn, port int) string {
	buf := make([]byte, 1024)
	c.SetDeadline(time.Now().Add(time.Second))
	n, err := c.Read(buf)
	if err != nil || n == 0 {
		c.SetDeadline(time.Now().Add(3 * time.Second))
		fmt.Fprintf(c, "GET / HTTP/1.0\r\nHost: x\r\nUser-Agent: portscan/%s\r\n\r\n", version)
		n, err = c.Read(buf)
		if err != nil || n == 0 {
			return ""
		}
	}
	line := string(buf[:n])
	if i := strings.IndexAny(line, "\r\n"); i > 0 {
		head := line[:i]
		if strings.HasPrefix(head, "HTTP/") {
			if k := strings.Index(strings.ToLower(line), "\nserver:"); k > 0 {
				rest := line[k+8:]
				if e := strings.IndexAny(rest, "\r\n"); e > 0 {
					return head + " | Server:" + strings.TrimSpace(rest[:e])
				}
			}
		}
		line = head
	}
	line = strings.Map(func(r rune) rune {
		if r < 32 || r > 126 {
			return -1
		}
		return r
	}, line)
	if len(line) > 120 {
		line = line[:120]
	}
	return strings.TrimSpace(line)
}

func main() {
	o := parseArgs(os.Args[1:])
	if o.jsonOut {
		jsonOut = true
		jsonEnc = json.NewEncoder(os.Stdout)
		emitBegin(os.Args[1:])
	}
	for _, ig := range o.ignored {
		fmt.Fprintf(os.Stderr, "[!] opção %s aceita mas ignorada (portscan só faz TCP connect)\n", ig)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	hosts := expandTargets(o.targets)
	start := time.Now()
	var out strings.Builder
	p := func(format string, a ...any) {
		s := fmt.Sprintf(format+"\n", a...)
		out.WriteString(s)
		if !jsonOut {
			fmt.Print(s)
		}
	}

	p("Starting portscan %s at %s", version, start.Format("2006-01-02 15:04 -0700"))
	fmt.Fprintf(os.Stderr, "[*] %d host(s) x %d porta(s) = %d probes, %d workers, timeout %s, %d retries\n",
		len(hosts), len(o.ports), len(hosts)*len(o.ports), o.concurrency, o.timeout, o.retries)

	open, noResp := scan(ctx, o, hosts, o.ports, o.minRate)

	if len(open) == 0 && len(o.ports) > 100 && ctx.Err() == nil {
		n := 100
		if n > len(topPortList) {
			n = len(topPortList)
		}
		fmt.Fprintf(os.Stderr, "[!] 0 porta(s) aberta(s) em %d portas: confirmando as %d mais comuns em ritmo baixo\n", len(o.ports), n)
		conf := *o
		conf.concurrency = 32
		conf.timeout = 5 * time.Second
		conf.retries = 3
		for _, h := range hosts {
			more, _ := scan(ctx, &conf, []string{h}, topPortList[:n], 0)
			for _, m := range more {
				if m.State == "open" {
					fmt.Fprintf(os.Stderr, "[+] %s:%d só apareceu na confirmação lenta — a varredura rápida MENTIU\n", m.Host, m.Port)
					open = append(open, m)
				}
			}
		}
		if len(open) > 0 {
			fmt.Fprintln(os.Stderr, "[!] o range completo precisa ser refeito devagar: portscan -p- -c 200 --timeout 5s --max-retries 3")
		}
	}

	if o.verify && len(noResp) > 0 && ctx.Err() == nil {
		fmt.Fprintf(os.Stderr, "[*] --verify: re-testando %d porta(s) sem resposta em ritmo baixo\n", len(noResp))
		slow := *o
		slow.concurrency = 32
		slow.timeout = 4 * time.Second
		slow.retries = 2
		byHost := map[string][]int{}
		for _, j := range noResp {
			byHost[j.host] = append(byHost[j.host], j.port)
		}
		for h, ports := range byHost {
			more, _ := scan(ctx, &slow, []string{h}, ports, 0)
			for _, m := range more {
				if m.State == "open" {
					fmt.Fprintf(os.Stderr, "[+] %s:%d só apareceu na varredura lenta\n", m.Host, m.Port)
					open = append(open, m)
				}
			}
		}
		sort.Slice(open, func(i, j int) bool {
			if open[i].Host != open[j].Host {
				return open[i].Host < open[j].Host
			}
			return open[i].Port < open[j].Port
		})
	}

	byHost := map[string][]result{}
	for _, r := range open {
		byHost[r.Host] = append(byHost[r.Host], r)
	}
	filteredByHost := map[string]int{}
	for _, j := range noResp {
		filteredByHost[j.host]++
	}

	for _, h := range hosts {
		rs := byHost[h]
		closed := len(o.ports) - len(rs) - filteredByHost[h]
		if len(rs) > 0 || closed > 0 {
			emitHost(h)
		}
		if o.openOnly && len(rs) == 0 {
			continue
		}
		p("")
		p("Scan report for %s", h)
		if len(rs) == 0 && filteredByHost[h] == len(o.ports) {
			p("Host parece down ou 100%% filtrado (%d portas sem resposta).", filteredByHost[h])
			continue
		}
		p("Host is up.")
		if closed > 0 {
			p("Not shown: %d closed tcp ports (conn-refused)", closed)
		}
		if filteredByHost[h] > 0 {
			p("Filtradas (sem resposta): %d", filteredByHost[h])
		}
		if o.banner {
			p("PORT      STATE SERVICE        VERSION")
		} else {
			p("PORT      STATE SERVICE")
		}
		for _, r := range rs {
			pp := fmt.Sprintf("%d/tcp", r.Port)
			if o.banner {
				p("%-9s %-5s %-14s %s", pp, r.State, r.Service, r.Banner)
			} else {
				p("%-9s %-5s %s", pp, r.State, r.Service)
			}
		}
		var list []string
		for _, r := range rs {
			list = append(list, strconv.Itoa(r.Port))
		}
		p("# open: %s", strings.Join(list, ","))
	}
	p("")
	p("portscan feito: %d host(s) varrido(s) em %.2fs — %d porta(s) aberta(s)",
		len(hosts), time.Since(start).Seconds(), len(open))
	if len(open) < 5 && (o.minRate >= 2000 || len(o.ports) > 1000) {
		fmt.Fprintln(os.Stderr, "[!] resultado magro: refaça devagar (-c 200 --timeout 5s --max-retries 3 --verify) antes de concluir")
	}

	writeOutputs(o, open, hosts, out.String())
	emitEnd(ctx.Err() == nil, ctxErrMsg(ctx))
}

func ctxErrMsg(ctx context.Context) string {
	if ctx.Err() == nil {
		return ""
	}
	return "interrompido: " + ctx.Err().Error()
}

func writeOutputs(o *options, open []result, hosts []string, normal string) {
	if o.outNormal != "" {
		if err := os.WriteFile(o.outNormal, []byte(normal), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "[!] -oN: %v\n", err)
		}
	}
	if o.outGrep != "" {
		var b strings.Builder
		byHost := map[string][]result{}
		for _, r := range open {
			byHost[r.Host] = append(byHost[r.Host], r)
		}
		for _, h := range hosts {
			var parts []string
			for _, r := range byHost[h] {
				parts = append(parts, fmt.Sprintf("%d/open/tcp//%s///", r.Port, r.Service))
			}
			fmt.Fprintf(&b, "Host: %s ()\tPorts: %s\n", h, strings.Join(parts, ", "))
		}
		if err := os.WriteFile(o.outGrep, []byte(b.String()), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "[!] -oG: %v\n", err)
		}
	}
	if o.outJSON != "" {
		data, _ := json.MarshalIndent(map[string]any{
			"tool": "portscan", "version": version, "hosts": hosts, "open": open,
		}, "", "  ")
		if err := os.WriteFile(o.outJSON, data, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "[!] -oJ: %v\n", err)
		}
	}
}

func serviceName(p int) string {
	if s, ok := services[p]; ok {
		return s
	}
	return "unknown"
}

var services = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 67: "dhcps", 69: "tftp",
	80: "http", 88: "kerberos-sec", 110: "pop3", 111: "rpcbind", 123: "ntp", 135: "msrpc",
	137: "netbios-ns", 138: "netbios-dgm", 139: "netbios-ssn", 143: "imap", 161: "snmp",
	389: "ldap", 443: "https", 445: "microsoft-ds", 464: "kpasswd5", 465: "smtps",
	500: "isakmp", 512: "exec", 513: "login", 514: "shell", 515: "printer", 548: "afp",
	554: "rtsp", 587: "submission", 593: "ncacn_http", 623: "ipmi", 631: "ipp", 636: "ldapssl",
	873: "rsync", 902: "vmware-auth", 990: "ftps", 993: "imaps", 995: "pop3s",
	1080: "socks", 1099: "rmiregistry", 1194: "openvpn", 1337: "waste", 1433: "ms-sql-s",
	1521: "oracle", 1723: "pptp", 1883: "mqtt", 2049: "nfs", 2181: "zookeeper",
	2375: "docker", 2376: "docker-s", 2379: "etcd", 3000: "http-alt", 3128: "squid-http",
	3268: "globalcatLDAP", 3269: "globalcatLDAPssl", 3306: "mysql", 3389: "ms-wbt-server",
	3690: "svn", 4000: "http-alt", 4200: "http-alt", 4369: "epmd", 4444: "krb524",
	4505: "salt", 4506: "salt", 4786: "smart-install", 5000: "upnp", 5001: "commplex-link",
	5060: "sip", 5432: "postgresql", 5601: "kibana", 5672: "amqp", 5900: "vnc",
	5985: "wsman", 5986: "wsmans", 6000: "x11", 6379: "redis", 6443: "kube-apiserver",
	6667: "irc", 7001: "weblogic", 7860: "gradio", 8000: "http-alt", 8008: "http-alt",
	8009: "ajp13", 8080: "http-proxy", 8081: "http-alt", 8088: "radan-http", 8089: "splunkd",
	8161: "activemq", 8443: "https-alt", 8500: "consul", 8888: "sun-answerbook",
	9000: "cslistener", 9042: "cassandra", 9090: "zeus-admin", 9092: "kafka",
	9100: "jetdirect", 9200: "elasticsearch", 9389: "adws", 9418: "git", 9443: "https-alt",
	10000: "snet-sensor-mgmt", 11211: "memcached", 11434: "ollama", 15672: "rabbitmq-mgmt",
	27017: "mongod", 27018: "mongod", 32768: "filenet-tms", 47001: "winrm-http",
	49152: "msrpc", 49153: "msrpc", 49154: "msrpc", 50000: "ibm-db2", 50070: "hadoop",
}

var topPortList = buildTopPorts()

func buildTopPorts() []int {
	base := []int{
		80, 23, 443, 21, 22, 25, 3389, 110, 445, 139, 143, 53, 135, 3306, 8080, 1723,
		111, 995, 993, 5900, 1025, 587, 8888, 199, 1720, 465, 548, 113, 81, 6001, 10000,
		514, 5060, 179, 1026, 2000, 8443, 8000, 32768, 554, 26, 1433, 49152, 2001, 515,
		8008, 49154, 1027, 5666, 646, 5000, 5631, 631, 49153, 8081, 2049, 88, 79, 5800,
		106, 2121, 1110, 49155, 6000, 513, 990, 5357, 427, 49156, 543, 544, 5101, 144,
		7, 389, 8009, 3128, 444, 9999, 5009, 7070, 5190, 3000, 5432, 1900, 3986, 13,
		1029, 9, 5051, 6646, 49157, 1028, 873, 1755, 2717, 4899, 9100, 119, 37, 1000,
		3001, 5001, 82, 10010, 1030, 9090, 2107, 1024, 2103, 6004, 1801, 5050, 19, 8031,
		1041, 255, 1049, 1048, 2967, 1053, 3703, 1056, 1065, 1064, 2605, 1054, 17, 808,
		3689, 1031, 1044, 1071, 5901, 100, 9102, 8010, 2869, 1039, 5120, 4001, 9535,
		464, 497, 1935, 2701, 10002, 1021, 1057, 1050, 5051, 8021, 636, 1032, 1034,
		1495, 3268, 3269, 5985, 5986, 9389, 47001, 593, 623, 1521, 2375, 2376, 2379,
		27017, 27018, 6379, 11211, 9200, 9300, 5601, 8161, 8500, 8983, 61616, 4369,
		15672, 5672, 1883, 8086, 8088, 50000, 50070, 7001, 7002, 8180, 8280, 8880,
		9080, 9443, 10001, 11434, 3690, 4444, 4445, 5555, 6666, 7777, 8899, 9001,
		9002, 9003, 9091, 9998, 4200, 5173, 3001, 7860, 8001, 8002, 8003, 8005, 8006,
		8007, 8082, 8083, 8084, 8085, 8086, 8087, 8089, 8090, 8091, 8092, 8093, 8100,
		8118, 8200, 8222, 8300, 8333, 8400, 8402, 8600, 8649, 8651, 8652, 8654, 8701,
		8800, 8873, 8994, 9010, 9011, 9040, 9050, 9071, 9081, 9101, 9103, 9110, 9111,
		9200, 9207, 9220, 9290, 9415, 9418, 9485, 9500, 9502, 9503, 9535, 9575, 9593,
		9594, 9595, 9618, 9666, 9876, 9877, 9878, 9900, 9917, 9929, 9943, 9944, 9968,
		10004, 10009, 10012, 10024, 10025, 10082, 10180, 10215, 10243, 10566, 10616,
		10617, 10621, 10626, 10628, 10629, 10778, 11110, 11967, 12000, 12174, 12265,
		12345, 13456, 13722, 13782, 13783, 14000, 14238, 14441, 14442, 15000, 15002,
		15003, 15004, 15660, 16000, 16001, 16012, 16016, 16018, 16080, 16113, 16992,
		16993, 17877, 17988, 18040, 18101, 18988, 19101, 19283, 19315, 19350, 19780,
		19801, 19842, 20000, 20005, 20031, 20221, 20222, 20828, 21571, 22939, 23502,
		24444, 24800, 25734, 25735, 26214, 27000, 27352, 27353, 27355, 27356, 27715,
		28201, 30000, 30718, 30951, 31038, 31337, 32769, 32770, 32771, 32772, 32773,
		32774, 32775, 32776, 32777, 32778, 32779, 32780, 32781, 32782, 32783, 32784,
		32785, 33354, 33899, 34571, 34572, 34573, 35500, 38292, 40193, 40911, 41511,
		42510, 44176, 44442, 44443, 44501, 45100, 48080, 49158, 49159, 49160, 49161,
		49163, 49165, 49167, 49175, 49176, 49400, 49999, 50001, 50002, 50003, 50006,
		50300, 50389, 50500, 50636, 50800, 51103, 51493, 52673, 52822, 52848, 52869,
		54045, 54328, 55055, 55056, 55555, 55600, 56737, 56738, 57294, 57797, 58080,
		60020, 60443, 61532, 61900, 62078, 63331, 64623, 64680, 65000, 65129, 65389,
	}
	seen := map[int]bool{}
	out := make([]int, 0, len(base))
	for _, p := range base {
		if p >= 1 && p <= 65535 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}
