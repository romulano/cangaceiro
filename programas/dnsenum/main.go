package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/rand"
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

const toolName = "dnsenum"

type ev map[string]any

var (
	jsonOut   bool
	jsonMu    sync.Mutex
	jsonW     *bufio.Writer
	jsonEnc   *json.Encoder
	jsonN     int
	jsonBegun bool
	jsonDone  bool
	jsonStart time.Time
)

func jsonEmit(kind string, fields ev) {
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

var (
	qMu   sync.Mutex
	qOK   int
	qErr  int
	qLast string
)

func noteQuery(err error) {
	qMu.Lock()
	defer qMu.Unlock()
	if err == nil {
		qOK++
		return
	}
	qErr++
	if qLast == "" {
		qLast = err.Error()
	}
}

func queryStats() (int, int, string) {
	qMu.Lock()
	defer qMu.Unlock()
	return qOK, qErr, qLast
}

func jsonBegin(argv []string) {
	if !jsonOut {
		return
	}
	jsonStart = time.Now()
	jsonW = bufio.NewWriter(os.Stdout)
	jsonEnc = json.NewEncoder(jsonW)
	jsonBegun = true
	jsonEmit("begin", ev{"v": 1, "argv": argv, "start": jsonStart.UTC().Format(time.RFC3339)})
}

func jsonEnd(ok bool, errMsg string) {
	if !jsonOut || !jsonBegun {
		return
	}
	jsonMu.Lock()
	if jsonDone {
		jsonMu.Unlock()
		return
	}
	jsonDone = true
	n := jsonN
	jsonMu.Unlock()
	f := ev{"ok": ok, "count": n, "dur_ms": int(time.Since(jsonStart).Milliseconds())}
	if errMsg != "" {
		f["err"] = errMsg
	}
	jsonEmit("end", f)
}

const (
	typeA     = 1
	typeNS    = 2
	typeCNAME = 5
	typeSOA   = 6
	typePTR   = 12
	typeMX    = 15
	typeTXT   = 16
	typeAAAA  = 28
	typeSRV   = 33
	typeANY   = 255
	typeAXFR  = 252
	typeHINFO = 13
	typeCAA   = 257
	typeRP    = 17
)

var typeNames = map[uint16]string{
	typeA: "A", typeNS: "NS", typeCNAME: "CNAME", typeSOA: "SOA", typePTR: "PTR",
	typeMX: "MX", typeTXT: "TXT", typeAAAA: "AAAA", typeSRV: "SRV", typeANY: "ANY",
	typeAXFR: "AXFR", typeHINFO: "HINFO", typeCAA: "CAA", typeRP: "RP",
}

func typeName(t uint16) string {
	if n, ok := typeNames[t]; ok {
		return n
	}
	return fmt.Sprintf("TYPE%d", t)
}

var nameTypes = map[string]uint16{
	"A": typeA, "NS": typeNS, "CNAME": typeCNAME, "SOA": typeSOA, "PTR": typePTR,
	"MX": typeMX, "TXT": typeTXT, "AAAA": typeAAAA, "SRV": typeSRV, "ANY": typeANY,
	"AXFR": typeAXFR,
}

type rr struct {
	Name  string
	TTL   uint32
	Type  uint16
	Value string
}

func (r rr) String() string {
	return fmt.Sprintf("%s\t%d\tIN\t%s\t%s", r.Name, r.TTL, typeName(r.Type), r.Value)
}

func encodeName(b []byte, name string) []byte {
	name = strings.TrimSuffix(name, ".")
	if name != "" {
		for _, label := range strings.Split(name, ".") {
			if len(label) > 63 {
				label = label[:63]
			}
			b = append(b, byte(len(label)))
			b = append(b, label...)
		}
	}
	return append(b, 0)
}

func buildQuery(id uint16, name string, qtype uint16, rd bool) []byte {
	b := make([]byte, 0, 64)
	var flags uint16
	if rd {
		flags |= 1 << 8
	}
	b = binary.BigEndian.AppendUint16(b, id)
	b = binary.BigEndian.AppendUint16(b, flags)
	b = binary.BigEndian.AppendUint16(b, 1)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = encodeName(b, name)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, 1)
	return b
}

func parseName(msg []byte, off int) (string, int, error) {
	var parts []string
	jumped := false
	end := off
	steps := 0
	for {
		if off >= len(msg) {
			return "", 0, fmt.Errorf("nome fora do buffer")
		}
		l := int(msg[off])
		if l == 0 {
			off++
			if !jumped {
				end = off
			}
			break
		}
		if l&0xC0 == 0xC0 {
			if off+1 >= len(msg) {
				return "", 0, fmt.Errorf("ponteiro truncado")
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:]) & 0x3FFF)
			if !jumped {
				end = off + 2
			}
			jumped = true
			off = ptr
			steps++
			if steps > 64 {
				return "", 0, fmt.Errorf("loop de compressão")
			}
			continue
		}
		off++
		if off+l > len(msg) {
			return "", 0, fmt.Errorf("label fora do buffer")
		}
		parts = append(parts, string(msg[off:off+l]))
		off += l
		if !jumped {
			end = off
		}
	}
	if len(parts) == 0 {
		return ".", end, nil
	}
	return strings.Join(parts, ".") + ".", end, nil
}

func parseRR(msg []byte, off int) (rr, int, error) {
	name, off, err := parseName(msg, off)
	if err != nil {
		return rr{}, 0, err
	}
	if off+10 > len(msg) {
		return rr{}, 0, fmt.Errorf("RR truncado")
	}
	t := binary.BigEndian.Uint16(msg[off:])
	ttl := binary.BigEndian.Uint32(msg[off+4:])
	rdlen := int(binary.BigEndian.Uint16(msg[off+8:]))
	off += 10
	if off+rdlen > len(msg) {
		return rr{}, 0, fmt.Errorf("rdata truncado")
	}
	rdata := msg[off : off+rdlen]
	val := ""
	switch t {
	case typeA:
		if rdlen == 4 {
			val = net.IP(rdata).String()
		}
	case typeAAAA:
		if rdlen == 16 {
			val = net.IP(rdata).String()
		}
	case typeNS, typeCNAME, typePTR:
		val, _, err = parseName(msg, off)
	case typeMX:
		if rdlen > 2 {
			var target string
			target, _, err = parseName(msg, off+2)
			val = fmt.Sprintf("%d %s", binary.BigEndian.Uint16(rdata), target)
		}
	case typeSRV:
		if rdlen > 6 {
			var target string
			target, _, err = parseName(msg, off+6)
			val = fmt.Sprintf("%d %d %d %s", binary.BigEndian.Uint16(rdata),
				binary.BigEndian.Uint16(rdata[2:]), binary.BigEndian.Uint16(rdata[4:]), target)
		}
	case typeTXT:
		var chunks []string
		for i := 0; i < len(rdata); {
			l := int(rdata[i])
			i++
			if i+l > len(rdata) {
				break
			}
			chunks = append(chunks, string(rdata[i:i+l]))
			i += l
		}
		val = `"` + strings.Join(chunks, " ") + `"`
	case typeHINFO:
		var chunks []string
		for i := 0; i < len(rdata); {
			l := int(rdata[i])
			i++
			if i+l > len(rdata) {
				break
			}
			chunks = append(chunks, `"`+string(rdata[i:i+l])+`"`)
			i += l
		}
		val = strings.Join(chunks, " ")
	case typeCAA:
		if rdlen > 2 {
			tagLen := int(rdata[1])
			if 2+tagLen <= rdlen {
				val = fmt.Sprintf("%d %s \"%s\"", rdata[0], rdata[2:2+tagLen], rdata[2+tagLen:])
			}
		}
	case typeSOA:
		mname, p, e := parseName(msg, off)
		if e == nil {
			rname, p2, e2 := parseName(msg, p)
			if e2 == nil && p2+20 <= len(msg) {
				val = fmt.Sprintf("%s %s %d %d %d %d %d", mname, rname,
					binary.BigEndian.Uint32(msg[p2:]), binary.BigEndian.Uint32(msg[p2+4:]),
					binary.BigEndian.Uint32(msg[p2+8:]), binary.BigEndian.Uint32(msg[p2+12:]),
					binary.BigEndian.Uint32(msg[p2+16:]))
			}
		}
	default:
		val = fmt.Sprintf("\\# %d %x", rdlen, rdata)
	}
	if err != nil {
		return rr{}, 0, err
	}
	return rr{Name: name, TTL: ttl, Type: t, Value: val}, off + rdlen, nil
}

type response struct {
	rcode   int
	answers []rr
	auth    []rr
	extra   []rr
}

func parseMessage(msg []byte) (*response, error) {
	if len(msg) < 12 {
		return nil, fmt.Errorf("mensagem curta demais")
	}
	r := &response{rcode: int(msg[3] & 0x0F)}
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))
	ns := int(binary.BigEndian.Uint16(msg[8:]))
	ar := int(binary.BigEndian.Uint16(msg[10:]))
	off := 12
	for i := 0; i < qd; i++ {
		_, o, err := parseName(msg, off)
		if err != nil {
			return nil, err
		}
		off = o + 4
	}
	read := func(n int, dst *[]rr) error {
		for i := 0; i < n; i++ {
			rec, o, err := parseRR(msg, off)
			if err != nil {
				return err
			}
			*dst = append(*dst, rec)
			off = o
		}
		return nil
	}
	if err := read(an, &r.answers); err != nil {
		return r, err
	}
	if err := read(ns, &r.auth); err != nil {
		return r, nil
	}
	read(ar, &r.extra)
	return r, nil
}

func query(ctx context.Context, server, name string, qtype uint16, timeout time.Duration) (*response, error) {
	id := uint16(rand.Intn(65535))
	q := buildQuery(id, name, qtype, true)

	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	if n >= 3 && buf[2]&0x02 != 0 {
		return queryTCP(ctx, server, name, qtype, timeout)
	}
	return parseMessage(buf[:n])
}

func queryTCP(ctx context.Context, server, name string, qtype uint16, timeout time.Duration) (*response, error) {
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	q := buildQuery(uint16(rand.Intn(65535)), name, qtype, true)
	framed := append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
	if _, err := c.Write(framed); err != nil {
		return nil, err
	}
	msg, err := readTCPMessage(c)
	if err != nil {
		return nil, err
	}
	return parseMessage(msg)
}

func readTCPMessage(c net.Conn) ([]byte, error) {
	var l [2]byte
	if _, err := ioReadFull(c, l[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(l[:]))
	buf := make([]byte, n)
	if _, err := ioReadFull(c, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func ioReadFull(c net.Conn, b []byte) (int, error) {
	total := 0
	for total < len(b) {
		n, err := c.Read(b[total:])
		if n > 0 {
			total += n
		}
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func axfr(ctx context.Context, server, zone string, timeout time.Duration) ([]rr, error) {
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout * 4))
	q := buildQuery(uint16(rand.Intn(65535)), zone, typeAXFR, false)
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
		return nil, err
	}
	var out []rr
	soaSeen := 0
	for {
		msg, err := readTCPMessage(c)
		if err != nil {
			if len(out) == 0 {
				return nil, err
			}
			return out, nil
		}
		r, err := parseMessage(msg)
		if err != nil {
			return out, err
		}
		if r.rcode != 0 {
			return nil, fmt.Errorf("recusado (rcode %d)", r.rcode)
		}
		for _, rec := range r.answers {
			if rec.Type == typeSOA {
				soaSeen++
			}
			out = append(out, rec)
		}
		if soaSeen >= 2 || len(r.answers) == 0 {
			return out, nil
		}
	}
}

type options struct {
	domain    string
	server    string
	types     []uint16
	wordlist  string
	doAXFR    bool
	doSRV     bool
	doAll     bool
	reverse   string
	threads   int
	timeout   time.Duration
	short     bool
	outFile   string
	quiet     bool
	ctfHost   bool
	jsonOut   bool
	extraName string
}

func usage() {
	fmt.Fprintf(os.Stderr, `dnsenum %s — consulta DNS, AXFR, brute de subdomínio e SRV de AD

USO
  dnsenum -d <dominio> -s <servidor> [opções]
  dnsenum @<servidor> <nome> [TIPO]            (forma compatível com o dig)

ALVO
  -d <dominio>     domínio/zona alvo
  -s <servidor>    servidor DNS (IP do DC/alvo); aceita "ip" ou "ip:porta"
  -t <TIPO>        tipo de registro: A AAAA CNAME NS SOA MX TXT SRV PTR ANY
  (CNAME pendurado para serviço de takeover conhecido vira achado dns-subdomain-takeover)
                   repetível ou lista "A,NS,MX"                   (padrão: A)

MODOS
  -axfr            tenta transferência de zona em todos os NS da zona
  -srv             consulta os SRV de Active Directory (_ldap/_kerberos/_gc/_msdcs)
  -w <arquivo>     brute force de subdomínio com a wordlist
  -x <cidr|ip>     PTR reverso de um IP ou de um /24
  -all             equivale a -axfr -srv + registros ANY/NS/MX/TXT/SOA

OPÇÕES
  -threads <n>     paralelismo do brute force                     (padrão: 30)
  -timeout <s>     timeout por consulta em segundos               (padrão: 3)
  -short           só os valores (equivalente ao +short do dig)
  -ctf-host        imprime a linha "ctf-host add <ip> <nomes>" ao final
  -o <arquivo>     grava a saída também em arquivo
  -q               silencioso: sem cabeçalho de seção
  -json            saída NDJSON no stdout: um evento por linha (ver EVENTOS.md);
                   o texto sai do stdout, o -o e o progresso no stderr continuam
  -h, --help       esta ajuda

EXEMPLOS
  # AXFR como no ctf-07 (dig @172.20.15.122 alvo-d.lab AXFR)
  dnsenum -d alvo-d.lab -s 172.20.15.122 -axfr

  # forma dig, idêntica
  dnsenum @172.20.15.122 alvo-d.lab AXFR

  # tudo que dá para tirar de um DC: AXFR + SRV + registros comuns
  dnsenum -d corp-a.lab -s 172.20.2.67 -all

  # brute force de subdomínio com 60 threads e registro no ctf-host
  dnsenum -d alvo-b.lab -s 172.20.11.152 -w seclists/Discovery/DNS/subdomains-top1million-5000.txt \
          -threads 60 -ctf-host

  # PTR de uma faixa inteira
  dnsenum -s 172.20.2.67 -x 172.20.2.0/24

  # mesma coleta, em NDJSON para o motor
  dnsenum -d alvo-d.lab -s 172.20.15.122 -axfr -json | jq -c .
`, version)
}

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "dnsenum: "+format+"\n", a...)
	fmt.Fprintln(os.Stderr, `tente "dnsenum -h"`)
	jsonEnd(false, fmt.Sprintf(format, a...))
	os.Exit(2)
}

func parseArgs(argv []string) *options {
	o := &options{threads: 30, timeout: 3 * time.Second}
	next := func(i *int, name string) string {
		if *i+1 >= len(argv) {
			die("a opção %s exige um valor", name)
		}
		*i++
		return argv[*i]
	}
	var positional []string
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "-h" || a == "--help":
			usage()
			os.Exit(0)
		case strings.HasPrefix(a, "@"):
			o.server = a[1:]
		case a == "-d" || a == "--domain":
			o.domain = next(&i, a)
		case a == "-s" || a == "--server":
			o.server = next(&i, a)
		case a == "-t" || a == "--type":
			for _, t := range strings.Split(strings.ToUpper(next(&i, a)), ",") {
				if v, ok := nameTypes[strings.TrimSpace(t)]; ok {
					o.types = append(o.types, v)
				} else {
					die("tipo de registro desconhecido: %s", t)
				}
			}
		case a == "-w":
			o.wordlist = next(&i, a)
		case a == "-axfr" || a == "--axfr":
			o.doAXFR = true
		case a == "-srv" || a == "--srv" || a == "-msdcs":
			o.doSRV = true
		case a == "-all" || a == "--all":
			o.doAll, o.doAXFR, o.doSRV = true, true, true
		case a == "-x":
			o.reverse = next(&i, a)
		case a == "-threads" || a == "--threads":
			o.threads, _ = strconv.Atoi(next(&i, a))
		case a == "-timeout":
			v, _ := strconv.Atoi(next(&i, a))
			o.timeout = time.Duration(v) * time.Second
		case a == "-short" || a == "+short":
			o.short = true
		case a == "-ctf-host":
			o.ctfHost = true
		case a == "-o":
			o.outFile = next(&i, a)
		case a == "-q":
			o.quiet = true
		case a == "-json" || a == "--json":
			o.jsonOut = true
		case strings.HasPrefix(a, "+"):
		case strings.HasPrefix(a, "-"):
			die("opção desconhecida: %s", a)
		default:
			positional = append(positional, a)
		}
	}
	for _, p := range positional {
		up := strings.ToUpper(p)
		if v, ok := nameTypes[up]; ok {
			o.types = append(o.types, v)
			if v == typeAXFR {
				o.doAXFR = true
			}
			continue
		}
		if o.domain == "" {
			o.domain = p
		} else {
			o.extraName = p
		}
	}
	if o.server == "" {
		if data, err := os.ReadFile("/etc/resolv.conf"); err == nil {
			for _, l := range strings.Split(string(data), "\n") {
				if f := strings.Fields(l); len(f) >= 2 && f[0] == "nameserver" {
					o.server = f[1]
					break
				}
			}
		}
		if o.server == "" {
			die("informe o servidor DNS com -s <ip> (ou @ip)")
		}
	}
	if !strings.Contains(o.server, ":") {
		o.server += ":53"
	}
	if o.domain == "" && o.reverse == "" {
		usage()
		fmt.Fprintln(os.Stderr, "\ndnsenum: informe o domínio com -d")
		os.Exit(2)
	}
	if len(o.types) == 0 && !o.doAXFR && !o.doSRV && o.wordlist == "" && o.reverse == "" {
		o.types = []uint16{typeA}
	}
	if o.threads < 1 {
		o.threads = 1
	}
	return o
}

func srvNames(domain string) []string {
	return []string{
		"_ldap._tcp." + domain,
		"_ldap._tcp.dc._msdcs." + domain,
		"_ldap._tcp.pdc._msdcs." + domain,
		"_ldap._tcp.gc._msdcs." + domain,
		"_kerberos._tcp." + domain,
		"_kerberos._udp." + domain,
		"_kerberos._tcp.dc._msdcs." + domain,
		"_kpasswd._tcp." + domain,
		"_gc._tcp." + domain,
		"_autodiscover._tcp." + domain,
		"_sip._tcp." + domain,
		"_vlmcs._tcp." + domain,
	}
}

type collector struct {
	mu    sync.Mutex
	lines []string
	names map[string]bool
	ips   map[string]bool
	out   *os.File
	quiet bool
	short bool
}

func (c *collector) section(title string) {
	if c.quiet {
		return
	}
	c.emit(fmt.Sprintf("\n=== %s ===", title))
}

func (c *collector) emit(s string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !jsonOut {
		fmt.Println(s)
	}
	c.lines = append(c.lines, s)
	if c.out != nil {
		fmt.Fprintln(c.out, s)
	}
}

var alvosTakeover = []struct{ sufixo, servico string }{
	{".s3.amazonaws.com", "AWS S3"}, {".s3-website", "AWS S3 website"},
	{".github.io", "GitHub Pages"}, {".herokuapp.com", "Heroku"}, {".herokudns.com", "Heroku"},
	{".wordpress.com", "WordPress"}, {".pantheonsite.io", "Pantheon"}, {".ghost.io", "Ghost"},
	{".zendesk.com", "Zendesk"}, {".readthedocs.io", "Read the Docs"}, {".surge.sh", "Surge.sh"},
	{".bitbucket.io", "Bitbucket"}, {".azurewebsites.net", "Azure App Service"},
	{".cloudapp.net", "Azure Cloud"}, {".trafficmanager.net", "Azure Traffic Manager"},
	{".blob.core.windows.net", "Azure Blob"}, {".netlify.app", "Netlify"}, {".netlify.com", "Netlify"},
	{".myshopify.com", "Shopify"}, {".wpengine.com", "WP Engine"}, {".unbouncepages.com", "Unbounce"},
	{".launchrock.com", "LaunchRock"}, {".uservoice.com", "UserVoice"}, {".webflow.io", "Webflow"},
	{".tilda.ws", "Tilda"}, {".helpscoutdocs.com", "Help Scout"}, {".desk.com", "Desk"},
	{".fastly.net", "Fastly"}, {".tumblr.com", "Tumblr"},
}

func takeoverSuspeito(cname string) string {
	l := strings.ToLower(strings.TrimSuffix(cname, "."))
	for _, a := range alvosTakeover {
		if strings.Contains(l, a.sufixo) {
			return a.servico
		}
	}
	return ""
}

func (c *collector) record(r rr) {
	if c.short {
		c.emit(r.Value)
	} else {
		c.emit(r.String())
	}
	jname := strings.TrimSuffix(r.Name, ".")
	if jname == "" {
		jname = "."
	}
	jsonEmit("dns", ev{
		"name":  jname,
		"type":  typeName(r.Type),
		"value": r.Value,
		"ttl":   r.TTL,
	})
	if r.Type == typeCNAME {
		if svc := takeoverSuspeito(r.Value); svc != "" {
			c.emit(fmt.Sprintf(";; POSSÍVEL TAKEOVER: %s → CNAME %s (%s) — verifique se o recurso está reivindicado",
				jname, r.Value, svc))
			jsonEmit("finding", ev{"ftype": "dns-subdomain-takeover", "sev": "med",
				"name": jname, "cname": r.Value, "servico": svc,
				"detail": "CNAME pendurado para " + svc + ": se o recurso não estiver reivindicado, dá para " +
					"registrá-lo e servir conteúdo no subdomínio. Confirme por HTTP (fingerprint de 'não reivindicado')."})
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	name := strings.TrimSuffix(r.Name, ".")
	if name != "" && name != "." {
		c.names[name] = true
	}
	if r.Type == typeA || r.Type == typeAAAA {
		c.ips[r.Value] = true
	}
}

func main() {
	o := parseArgs(os.Args[1:])
	jsonOut = o.jsonOut
	jsonBegin(os.Args[1:])
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	c := &collector{names: map[string]bool{}, ips: map[string]bool{}, quiet: o.quiet, short: o.short}
	if o.outFile != "" {
		fh, err := os.Create(o.outFile)
		if err != nil {
			die("-o: %v", err)
		}
		defer fh.Close()
		c.out = fh
	}

	target := o.domain
	if o.extraName != "" {
		target = o.extraName
	}

	types := o.types
	if o.doAll {
		types = append(types, typeSOA, typeNS, typeANY, typeMX, typeTXT, typeA)
	}
	seenT := map[uint16]bool{}
	for _, t := range types {
		if t == typeAXFR || seenT[t] {
			continue
		}
		seenT[t] = true
		c.section(fmt.Sprintf("%s %s", typeName(t), target))
		r, err := query(ctx, o.server, target, t, o.timeout)
		noteQuery(err)
		if err != nil {
			c.emit(fmt.Sprintf(";; erro: %v", err))
			jsonEmit("log", ev{"lvl": "error", "msg": fmt.Sprintf("consulta %s %s falhou: %v", typeName(t), target, err)})
			continue
		}
		if r.rcode != 0 {
			c.emit(fmt.Sprintf(";; status: %s", rcodeName(r.rcode)))
		}
		for _, rec := range r.answers {
			c.record(rec)
		}
		for _, rec := range r.auth {
			if rec.Type == typeSOA || rec.Type == typeNS {
				c.record(rec)
			}
		}
	}

	if o.doAXFR {
		c.section("AXFR " + o.domain)
		servers := map[string]bool{o.server: true}
		if r, err := query(ctx, o.server, o.domain, typeNS, o.timeout); err == nil {
			for _, ns := range r.answers {
				if ns.Type != typeNS {
					continue
				}
				host := strings.TrimSuffix(ns.Value, ".")
				if a, err := query(ctx, o.server, host, typeA, o.timeout); err == nil {
					for _, rec := range a.answers {
						if rec.Type == typeA {
							servers[rec.Value+":53"] = true
						}
					}
				}
			}
		}
		ok := false
		for s := range servers {
			recs, err := axfr(ctx, s, o.domain, o.timeout)
			noteQuery(err)
			if err != nil || len(recs) == 0 {
				c.emit(fmt.Sprintf(";; AXFR em %s falhou: %v", s, errOr(err, "zona vazia")))
				jsonEmit("log", ev{"lvl": "warn", "msg": fmt.Sprintf("AXFR em %s falhou: %v", s, errOr(err, "zona vazia"))})
				continue
			}
			ok = true
			c.emit(fmt.Sprintf(";; AXFR em %s: %d registros", s, len(recs)))
			jsonEmit("finding", axfrFinding(s, o.domain, len(recs)))
			for _, rec := range recs {
				c.record(rec)
			}
		}
		if !ok {
			c.emit(";; nenhum NS aceitou transferência de zona")
			jsonEmit("log", ev{"lvl": "warn", "msg": "nenhum NS aceitou transferência de zona"})
		}
	}

	if o.doSRV {
		c.section("SRV / _msdcs " + o.domain)
		for _, n := range srvNames(o.domain) {
			r, err := query(ctx, o.server, n, typeSRV, o.timeout)
			noteQuery(err)
			if err != nil || r.rcode != 0 || len(r.answers) == 0 {
				continue
			}
			for _, rec := range r.answers {
				c.record(rec)
			}
			for _, rec := range r.extra {
				if rec.Type == typeA || rec.Type == typeAAAA {
					c.record(rec)
				}
			}
		}
	}

	if o.wordlist != "" {
		c.section("brute force de subdomínio")
		bruteForce(ctx, o, c)
	}

	if o.reverse != "" {
		c.section("PTR " + o.reverse)
		reverseScan(ctx, o, c)
	}

	if o.ctfHost {
		printCtfHost(c)
	}

	okQ, errQ, lastErr := queryStats()
	switch {
	case ctx.Err() != nil:
		jsonEnd(false, "interrompido por sinal")
	case okQ == 0 && errQ > 0:
		jsonEnd(false, fmt.Sprintf("nenhuma consulta respondeu (%d falha(s)): %s", errQ, lastErr))
	default:
		jsonEnd(true, "")
	}
}

func axfrFinding(server, zone string, n int) ev {
	f := ev{
		"ftype":  "axfr",
		"sev":    "high",
		"title":  fmt.Sprintf("AXFR permitido em %s", server),
		"detail": fmt.Sprintf("%d registros transferidos da zona %s", n, zone),
	}
	host, port, err := net.SplitHostPort(server)
	if err != nil {
		f["host"] = server
		return f
	}
	f["host"] = host
	if p, err := strconv.Atoi(port); err == nil {
		f["port"] = p
	}
	return f
}

func errOr(err error, alt string) string {
	if err != nil {
		return err.Error()
	}
	return alt
}

func rcodeName(rc int) string {
	switch rc {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	}
	return fmt.Sprintf("RCODE%d", rc)
}

func bruteForce(ctx context.Context, o *options, c *collector) {
	words := loadWords(o.wordlist)
	wildcard := map[string]bool{}
	for _, probe := range []string{"dnsenum-nao-existe-a1b2", "zz9-inexistente-c3d4"} {
		if r, err := query(ctx, o.server, probe+"."+o.domain, typeA, o.timeout); err == nil && r.rcode == 0 {
			for _, rec := range r.answers {
				if rec.Type == typeA {
					wildcard[rec.Value] = true
				}
			}
		}
	}
	if len(wildcard) > 0 {
		var ips []string
		for ip := range wildcard {
			ips = append(ips, ip)
		}
		sort.Strings(ips)
		c.emit(fmt.Sprintf(";; WILDCARD detectado (%s) — respostas iguais a ele serão ignoradas",
			strings.Join(ips, ", ")))
		jsonEmit("log", ev{"lvl": "warn", "msg": fmt.Sprintf("wildcard detectado (%s): respostas iguais a ele são descartadas",
			strings.Join(ips, ", "))})
	}

	jobs := make(chan string, o.threads*2)
	var wg sync.WaitGroup
	var done, found int64
	for i := 0; i < o.threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for w := range jobs {
				if ctx.Err() != nil {
					return
				}
				name := w + "." + o.domain
				r, err := query(ctx, o.server, name, typeA, o.timeout)
				noteQuery(err)
				atomic.AddInt64(&done, 1)
				if err != nil || r == nil || r.rcode != 0 || len(r.answers) == 0 {
					continue
				}
				hit := false
				for _, rec := range r.answers {
					if rec.Type == typeA && wildcard[rec.Value] {
						continue
					}
					if rec.Type == typeA || rec.Type == typeAAAA || rec.Type == typeCNAME {
						c.record(rec)
						hit = true
					}
				}
				if hit {
					atomic.AddInt64(&found, 1)
				}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, w := range words {
			select {
			case jobs <- w:
			case <-ctx.Done():
				return
			}
		}
	}()
	wg.Wait()
	fmt.Fprintf(os.Stderr, "[*] %d nomes testados, %d subdomínio(s) encontrado(s)\n", done, found)
}

func reverseScan(ctx context.Context, o *options, c *collector) {
	var ips []string
	if strings.Contains(o.reverse, "/") {
		ip, ipnet, err := net.ParseCIDR(o.reverse)
		if err != nil {
			die("-x: %v", err)
		}
		for cur := ip.Mask(ipnet.Mask).To4(); cur != nil && ipnet.Contains(cur); cur = nextIP(cur) {
			ips = append(ips, cur.String())
		}
	} else {
		ips = []string{o.reverse}
	}
	jobs := make(chan string, o.threads*2)
	var wg sync.WaitGroup
	for i := 0; i < o.threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					return
				}
				p := net.ParseIP(ip).To4()
				if p == nil {
					continue
				}
				arpa := fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", p[3], p[2], p[1], p[0])
				r, err := query(ctx, o.server, arpa, typePTR, o.timeout)
				noteQuery(err)
				if err != nil || r.rcode != 0 {
					continue
				}
				for _, rec := range r.answers {
					if rec.Type == typePTR {
						c.record(rec)
					}
				}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, ip := range ips {
			select {
			case jobs <- ip:
			case <-ctx.Done():
				return
			}
		}
	}()
	wg.Wait()
}

func printCtfHost(c *collector) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.names) == 0 {
		return
	}
	var names []string
	for n := range c.names {
		if !strings.HasPrefix(n, "_") && !strings.HasSuffix(n, ".in-addr.arpa") {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	var ips []string
	for ip := range c.ips {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	ip := "<ip>"
	if len(ips) > 0 {
		ip = ips[0]
	}
	if jsonOut {
		return
	}
	fmt.Printf("\n# registre os nomes (nunca edite /etc/hosts na mão):\nctf-host add %s %s\n",
		ip, strings.Join(names, " "))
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

func loadWords(path string) []string {
	fh, err := os.Open(path)
	if err != nil {
		die("wordlist: %v", err)
	}
	defer fh.Close()
	var out []string
	seen := map[string]bool{}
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
	return out
}
