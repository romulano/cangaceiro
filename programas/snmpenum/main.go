package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	verV1  = 0
	verV2c = 1
)

var windowsOIDs = []struct{ oid, label string }{
	{"1.3.6.1.2.1.1", "system (sysDescr/sysName/sysContact/uptime)"},
	{"1.3.6.1.4.1.77.1.2.25", "usuários locais (LanMgr)"},
	{"1.3.6.1.4.1.77.1.2.3.1.1", "shares (LanMgr)"},
	{"1.3.6.1.4.1.77.1.2.27", "domínio/logon (LanMgr)"},
	{"1.3.6.1.2.1.25.1", "hrSystem (uptime, usuários logados, processos)"},
	{"1.3.6.1.2.1.25.4.2.1.2", "processos: nome"},
	{"1.3.6.1.2.1.25.4.2.1.4", "processos: caminho do binário"},
	{"1.3.6.1.2.1.25.4.2.1.5", "processos: LINHA DE COMANDO (credenciais!)"},
	{"1.3.6.1.2.1.25.6.3.1.2", "software instalado"},
	{"1.3.6.1.2.1.25.2.3.1.3", "discos/volumes"},
	{"1.3.6.1.2.1.25.3.8.1.2", "arquivos/dispositivos"},
	{"1.3.6.1.2.1.2.2.1.2", "interfaces de rede"},
	{"1.3.6.1.2.1.4.20.1.1", "endereços IP"},
	{"1.3.6.1.2.1.6.13.1.3", "conexões TCP (portas locais)"},
	{"1.3.6.1.2.1.25.5.1.1.2", "processos: usuário dono"},
}

type varbind struct {
	oid  []uint32
	tag  byte
	val  []byte
	text string
}

func usage() {
	w := flag.CommandLine.Output()
	fmt.Fprint(w, `snmpenum 1.0 — cliente SNMP v1/v2c: walk, get, brute de community, presets Windows

Substitui snmpwalk/snmpget/onesixtyone (nenhum instalado neste host) e cobre a
superfície UDP que o portscan não varre.

USO
  snmpenum -t <ip> [-c <community>] [-preset windows] [OID...]
  snmpenum -t <ip> -brute <arquivo-de-communities>
  snmpenum -t <ip> -c public -get 1.3.6.1.2.1.1.1.0

ALVO
  -t <ip[:porta]>    agente SNMP                       (obrigatório; porta 161)
  -c <community>     community string                                (padrão: public)
  -v <1|2c>          versão do SNMP                                 (padrão: 2c)
  -timeout <d>       timeout por requisição                          (padrão: 3s)
  -retries <n>       reenvios por requisição                         (padrão: 2)

MODOS
  (OIDs)             faz walk de cada OID dado (getnext/getbulk até sair da subárvore)
  -preset windows    percorre as subárvores úteis de um Windows (usuários, shares,
                     processos + LINHA DE COMANDO, software, discos, TCP)
  -get               em vez de walk, faz um GET simples de cada OID
  -brute <arquivo>   testa cada community do arquivo e imprime as que respondem
  -brute-default     mesmo brute com a lista embutida de 20 communities comuns
                     (é o modo que o ctfmotor usa: não depende de wordlist no disco)

DESEMPENHO
  -j <n>             subárvores percorridas em paralelo               (padrão: 6)
  -bulk <n>          max-repetitions do GETBULK (v2c; 1 = getnext)    (padrão: 25)

SAÍDA
  -json              NDJSON no stdout (ver programas/EVENTOS.md)
  -o <arquivo>       grava também em arquivo
  -q                 silencioso: sem cabeçalho de seção
  -h, --help         esta ajuda

EXEMPLOS
  # 1) enumeração completa de um Windows (o que resolveu a máquina 03)
  snmpenum -t 172.20.5.150 -c public -preset windows -o ctf-09/logs/snmp.txt

  # 2) descobrir a community antes de tudo
  snmpenum -t 172.20.5.150 -brute seclists/Miscellaneous/snmp-communities.txt

  # 3) só as linhas de comando dos processos (onde senha aparece)
  snmpenum -t 172.20.5.150 -c public 1.3.6.1.2.1.25.4.2.1.5

  # 4) um GET pontual do sysDescr
  snmpenum -t 172.20.5.150 -c public -get 1.3.6.1.2.1.1.1.0
`)
}

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "snmpenum: "+format+"\n", a...)
	usage()
	os.Exit(2)
}

var defaultCommunities = []string{
	"public", "private", "community", "manager", "admin", "administrator", "root",
	"secret", "write", "read", "monitor", "cisco", "snmp", "snmpd", "default",
	"guest", "test", "internal", "all", "access",
}

func main() {
	flag.CommandLine.Usage = usage
	var (
		target  = flag.String("t", "", "agente SNMP")
		comm    = flag.String("c", "public", "community")
		verStr  = flag.String("v", "2c", "versão SNMP")
		timeout = flag.Duration("timeout", 3*time.Second, "timeout")
		retries = flag.Int("retries", 2, "reenvios")
		preset  = flag.String("preset", "", "preset (windows)")
		doGet   = flag.Bool("get", false, "GET em vez de walk")
		brute   = flag.String("brute", "", "arquivo de communities (vazio = lista embutida)")
		bruteOn = flag.Bool("brute-default", false, "brute com a lista embutida")
		jobs    = flag.Int("j", 6, "subárvores em paralelo")
		bulk    = flag.Int("bulk", 25, "max-repetitions")
		jsonOut = flag.Bool("json", false, "NDJSON")
		outFile = flag.String("o", "", "arquivo de saída")
		quiet   = flag.Bool("q", false, "silencioso")
	)
	flag.Parse()
	if *target == "" {
		fail("-t <ip> é obrigatório")
	}
	addr := *target
	if !strings.Contains(addr, ":") {
		addr += ":161"
	}
	ver := verV2c
	switch *verStr {
	case "1":
		ver = verV1
	case "2c", "2":
		ver = verV2c
	default:
		fail("-v aceita 1 ou 2c (recebi %q)", *verStr)
	}
	if *bulk < 1 {
		*bulk = 1
	}
	if *jobs < 1 {
		*jobs = 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var out *bufio.Writer
	if *outFile != "" {
		f, err := os.Create(*outFile)
		if err != nil {
			fail("não consegui criar %s: %v", *outFile, err)
		}
		defer f.Close()
		out = bufio.NewWriter(f)
		defer out.Flush()
	}

	cl := &client{addr: addr, timeout: *timeout, retries: *retries, ver: ver}

	if *brute != "" || *bruteOn {
		list := defaultCommunities
		if *brute != "" {
			b, err := os.ReadFile(*brute)
			if err != nil {
				fail("não consegui ler %s: %v", *brute, err)
			}
			list = nil
			for _, l := range strings.Split(string(b), "\n") {
				l = strings.TrimSpace(l)
				if l != "" && !strings.HasPrefix(l, "#") {
					list = append(list, l)
				}
			}
		}
		bruteStart := time.Now()
		if *jsonOut {
			emitBegin()
		} else if !*quiet {
			fmt.Fprintf(os.Stderr, "[*] brute de community: %d candidata(s) em %s\n", len(list), addr)
		}
		found := 0
		hostIP := addr
		if i := strings.LastIndex(hostIP, ":"); i > 0 {
			hostIP = hostIP[:i]
		}
		sysDescr, _ := parseOID("1.3.6.1.2.1.1.1.0")
		for _, c := range list {
			if ctx.Err() != nil {
				break
			}
			cl.community = c
			vbs, err := cl.get(ctx, [][]uint32{sysDescr})
			if err != nil || len(vbs) == 0 || vbs[0].tag == tagNoSuchObject {
				continue
			}
			found++
			line := fmt.Sprintf("[+] community VÁLIDA: %q → %s", c, vbs[0].text)
			if *jsonOut {
				if found == 1 {
					emit("port", map[string]any{"host": hostIP, "port": 161,
						"proto": "udp", "state": "open", "service": "snmp"})
				}
				sev := "high"
				if !ehCommunityDeCatalogo(c) {
					sev = "med"
				}
				emit("finding", map[string]any{"ftype": "snmp-community-default", "sev": sev,
					"host": hostIP, "port": 161, "alvo": c,
					"title": "agente SNMP responde com community " + strconv.Quote(c),
					"detail": "SNMPv1/v2c não tem autenticação: a community viaja em texto claro e é o " +
						"único segredo. sysDescr: " + vbs[0].text,
					"cmds": []string{
						fmt.Sprintf("snmpenum -t %s -c %s -preset windows", hostIP, c),
						fmt.Sprintf("snmpenum -t %s -c %s 1.3.6.1.2.1.25.4.2.1.5", hostIP, c),
					}})
				emit("cred", map[string]any{"user": "(community)", "secret": c,
					"type": "key", "service": "snmp", "target": hostIP, "valid": true})
			} else {
				fmt.Println(line)
			}
			if out != nil {
				fmt.Fprintln(out, line)
			}
		}
		if *jsonOut {
			emitEnd(true, found, bruteStart, "")
		}
		if found == 0 {
			fmt.Fprintln(os.Stderr, "[*] nenhuma community respondeu")
			os.Exit(1)
		}
		return
	}

	cl.community = *comm

	type job struct{ oid, label string }
	var targets []job
	for _, a := range flag.Args() {
		targets = append(targets, job{oid: a})
	}
	if *preset == "windows" {
		for _, w := range windowsOIDs {
			targets = append(targets, job{oid: w.oid, label: w.label})
		}
	}
	if len(targets) == 0 {
		fail("informe ao menos um OID ou use -preset windows")
	}

	walkStart := time.Now()
	hostIP := addr
	if i := strings.LastIndex(hostIP, ":"); i > 0 {
		hostIP = hostIP[:i]
	}
	if *jsonOut {
		emitBegin()
		emit("port", map[string]any{"host": hostIP, "port": 161, "proto": "udp",
			"state": "open", "service": "snmp"})
	} else if !*quiet {
		fmt.Fprintf(os.Stderr, "[*] snmpenum %s community=%q v%s — %d subárvore(s), %d em paralelo\n",
			addr, cl.community, *verStr, len(targets), *jobs)
	}

	type result struct {
		job
		vbs []varbind
		err error
	}
	results := make([]result, len(targets))
	sem := make(chan struct{}, *jobs)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t job) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			root, err := parseOID(t.oid)
			if err != nil {
				results[i] = result{job: t, err: err}
				return
			}
			var vbs []varbind
			if *doGet {
				vbs, err = cl.get(ctx, [][]uint32{root})
			} else {
				vbs, err = cl.walk(ctx, root, *bulk)
			}
			results[i] = result{job: t, vbs: vbs, err: err}
		}(i, t)
	}
	wg.Wait()

	bw := bufio.NewWriter(os.Stdout)
	defer bw.Flush()
	total := 0
	for _, r := range results {
		if !*jsonOut {
			hdr := "=== " + r.oid
			if r.label != "" {
				hdr += "  — " + r.label
			}
			hdr += " ==="
			if !*quiet {
				fmt.Fprintln(bw, hdr)
				if out != nil {
					fmt.Fprintln(out, hdr)
				}
			}
		}
		if r.err != nil {
			fmt.Fprintf(os.Stderr, "[!] %s: %v\n", r.oid, r.err)
			continue
		}
		for _, vb := range r.vbs {
			total++
			line := fmt.Sprintf("%s = %s", oidString(vb.oid), vb.text)
			if *jsonOut {
				oid := oidString(vb.oid)
				emit("snmp", map[string]any{"oid": oid, "value": vb.text, "subtree": r.oid,
					"host": hostIP})
				if nome, ok := camposLivres[oid]; ok {
					valor := strings.TrimPrefix(vb.text, "STRING: ")
					if motivo, achou := pareceSegredo(valor); achou {
						emit("finding", map[string]any{"ftype": "snmp-secret-em-mib",
							"sev": "crit", "host": hostIP, "port": 161, "alvo": oid,
							"title": "credencial em texto claro no campo " + nome + " do SNMP",
							"detail": "Detectado por " + motivo + ". Valor: " + valor +
								" — campo de documentação, legível por quem souber a community.",
							"cmds": []string{
								"nxc smb " + hostIP + " -u <user> -p <senha> --shares",
								"nxc winrm " + hostIP + " -u <user> -p <senha>",
							}})
					}
				}
				if strings.HasPrefix(oid, "1.3.6.1.4.1.77.1.2.25.") {
					if u := strings.TrimPrefix(vb.text, "STRING: "); u != "" {
						emit("user", map[string]any{"user": u, "source": "snmpenum", "valid": true})
					}
				}
				if strings.HasPrefix(oid, "1.3.6.1.4.1.77.1.2.3.1.1.") {
					if n := strings.TrimPrefix(vb.text, "STRING: "); n != "" {
						emit("share", map[string]any{"host": hostIP, "name": n,
							"comment": "via SNMP LanMgr MIB"})
					}
				}
			} else {
				fmt.Fprintln(bw, line)
			}
			if out != nil {
				fmt.Fprintln(out, line)
			}
		}
		if !*jsonOut {
			bw.Flush()
		}
	}
	if *jsonOut {
		if total > 0 {
			emit("finding", map[string]any{"ftype": "snmp-inventario", "sev": "info",
				"host": hostIP, "port": 161, "alvo": "1.3.6.1",
				"title": fmt.Sprintf("SNMP entregou %d varbind(s) de inventário", total),
				"detail": "contas locais, shares, processos com linha de comando, software " +
					"instalado e conexões TCP — superfície, não defeito, mas é onde " +
					"credencial de serviço aparece (1.3.6.1.2.1.25.4.2.1.5)."})
		}
		emitEnd(true, total, walkStart, "")
	} else if !*quiet {
		fmt.Fprintf(os.Stderr, "[*] %d varbind(s)\n", total)
	}
	if total == 0 {
		os.Exit(1)
	}
}

type client struct {
	addr      string
	community string
	timeout   time.Duration
	retries   int
	ver       int
	reqID     int64
	mu        sync.Mutex
}

func (c *client) nextID() int64 {
	c.mu.Lock()
	c.reqID++
	id := c.reqID
	c.mu.Unlock()
	return 1000 + id
}

func (c *client) exchange(ctx context.Context, pduTag byte, oids [][]uint32, nonRep, maxRep int) ([]varbind, error) {
	var vbl []byte
	for _, o := range oids {
		enc, err := encodeOID(o)
		if err != nil {
			return nil, err
		}
		vbl = append(vbl, tlv(tagSequence, append(enc, tlv(tagNull, nil)...))...)
	}
	id := c.nextID()
	body := encodeInt(tagInteger, id)
	if pduTag == pduGetBulkRequest {
		body = append(body, encodeInt(tagInteger, int64(nonRep))...)
		body = append(body, encodeInt(tagInteger, int64(maxRep))...)
	} else {
		body = append(body, encodeInt(tagInteger, 0)...)
		body = append(body, encodeInt(tagInteger, 0)...)
	}
	body = append(body, tlv(tagSequence, vbl)...)
	pdu := tlv(pduTag, body)

	msg := encodeInt(tagInteger, int64(c.ver))
	msg = append(msg, tlv(tagOctetString, []byte(c.community))...)
	msg = append(msg, pdu...)
	pkt := tlv(tagSequence, msg)

	conn, err := net.Dial("udp", c.addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	buf := make([]byte, 65535)
	var lastErr error
	for attempt := 0; attempt <= c.retries; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if _, err := conn.Write(pkt); err != nil {
			return nil, err
		}
		conn.SetReadDeadline(time.Now().Add(c.timeout))
		n, err := conn.Read(buf)
		if err != nil {
			lastErr = err
			continue
		}
		return parseResponse(buf[:n])
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("sem resposta")
	}
	return nil, lastErr
}

func parseResponse(b []byte) ([]varbind, error) {
	top, _, err := readTLV(b)
	if err != nil {
		return nil, err
	}
	if top.tag != tagSequence {
		return nil, fmt.Errorf("resposta não é SEQUENCE (tag 0x%02x)", top.tag)
	}
	p := top.val
	v, n, err := readTLV(p)
	if err != nil {
		return nil, err
	}
	_ = v
	p = p[n:]
	_, n, err = readTLV(p)
	if err != nil {
		return nil, err
	}
	p = p[n:]
	pdu, _, err := readTLV(p)
	if err != nil {
		return nil, err
	}
	q := pdu.val
	for i := 0; i < 3; i++ {
		t, n, err := readTLV(q)
		if err != nil {
			return nil, err
		}
		if i == 1 && decodeInt(t.val) != 0 {
			return nil, fmt.Errorf("agente devolveu error-status %d", decodeInt(t.val))
		}
		q = q[n:]
	}
	vbl, _, err := readTLV(q)
	if err != nil {
		return nil, err
	}
	var out []varbind
	r := vbl.val
	for len(r) > 0 {
		one, n, err := readTLV(r)
		if err != nil {
			return nil, err
		}
		r = r[n:]
		s := one.val
		oidT, m, err := readTLV(s)
		if err != nil {
			return nil, err
		}
		s = s[m:]
		valT, _, err := readTLV(s)
		if err != nil {
			return nil, err
		}
		out = append(out, varbind{
			oid:  decodeOID(oidT.val),
			tag:  valT.tag,
			val:  valT.val,
			text: renderValue(valT),
		})
	}
	return out, nil
}

func renderValue(t tlvVal) string {
	switch t.tag {
	case tagOctetString:
		s := string(t.val)
		printable := true
		for _, c := range t.val {
			if c < 9 || (c > 13 && c < 32) || c == 127 {
				printable = false
				break
			}
		}
		if printable {
			return "STRING: " + strings.TrimRight(s, "\x00")
		}
		return "HEX: " + hex.EncodeToString(t.val)
	case tagInteger:
		return fmt.Sprintf("INTEGER: %d", decodeInt(t.val))
	case tagCounter32:
		return fmt.Sprintf("Counter32: %d", decodeUint(t.val))
	case tagGauge32:
		return fmt.Sprintf("Gauge32: %d", decodeUint(t.val))
	case tagTimeTicks:
		return fmt.Sprintf("Timeticks: %d", decodeUint(t.val))
	case tagCounter64:
		return fmt.Sprintf("Counter64: %d", decodeUint(t.val))
	case tagIPAddress:
		if len(t.val) == 4 {
			return fmt.Sprintf("IpAddress: %d.%d.%d.%d", t.val[0], t.val[1], t.val[2], t.val[3])
		}
		return "IpAddress: " + hex.EncodeToString(t.val)
	case tagOID:
		return "OID: " + oidString(decodeOID(t.val))
	case tagNull:
		return "NULL"
	case tagNoSuchObject:
		return "noSuchObject"
	case tagNoSuchInstance:
		return "noSuchInstance"
	case tagEndOfMibView:
		return "endOfMibView"
	default:
		return fmt.Sprintf("tag0x%02x: %s", t.tag, hex.EncodeToString(t.val))
	}
}

func (c *client) get(ctx context.Context, oids [][]uint32) ([]varbind, error) {
	return c.exchange(ctx, pduGetRequest, oids, 0, 0)
}

func (c *client) walk(ctx context.Context, root []uint32, bulk int) ([]varbind, error) {
	var out []varbind
	cur := append([]uint32(nil), root...)
	seen := 0
	for {
		if ctx.Err() != nil {
			return out, nil
		}
		tag := byte(pduGetNextRequest)
		rep := 0
		if c.ver == verV2c && bulk > 1 {
			tag = pduGetBulkRequest
			rep = bulk
		}
		vbs, err := c.exchange(ctx, tag, [][]uint32{cur}, 0, rep)
		if err != nil {
			if len(out) > 0 {
				return out, nil
			}
			return nil, err
		}
		if len(vbs) == 0 {
			return out, nil
		}
		advanced := false
		for _, vb := range vbs {
			if !hasPrefix(vb.oid, root) || vb.tag == tagEndOfMibView {
				return out, nil
			}
			if !oidLess(cur, vb.oid) && seen > 0 {
				return out, nil
			}
			out = append(out, vb)
			cur = vb.oid
			seen++
			advanced = true
			if len(out) > 50000 {
				return out, nil
			}
		}
		if !advanced {
			return out, nil
		}
	}
}

func emit(kind string, m map[string]any) {
	full := make(map[string]any, len(m)+2)
	for k, v := range m {
		full[k] = v
	}
	full["kind"] = kind
	full["tool"] = "snmpenum"
	b, err := json.Marshal(full)
	if err != nil {
		return
	}
	os.Stdout.Write(b)
	os.Stdout.Write([]byte{'\n'})
}

func emitBegin() {
	emit("begin", map[string]any{"v": 1, "argv": os.Args[1:], "start": time.Now().Format(time.RFC3339)})
}

func emitEnd(ok bool, count int, start time.Time, errMsg string) {
	m := map[string]any{"ok": ok, "count": count, "dur_ms": time.Since(start).Milliseconds()}
	if errMsg != "" {
		m["err"] = errMsg
	}
	emit("end", m)
}

var camposLivres = map[string]string{
	"1.3.6.1.2.1.1.1.0": "sysDescr",
	"1.3.6.1.2.1.1.4.0": "sysContact",
	"1.3.6.1.2.1.1.5.0": "sysName",
	"1.3.6.1.2.1.1.6.0": "sysLocation",
}

var pistasDeSegredo = []string{
	"senha", "password", "passwd", "pwd", "pass:", "pass ", "credential", "cred",
	"login", "user:", "usuario", "usuário", "admin:", "administrator:", "key:", "token",
	"secret", "segredo",
}

func pareceSegredo(v string) (string, bool) {
	low := strings.ToLower(v)
	for _, p := range pistasDeSegredo {
		if strings.Contains(low, p) {
			return "palavra-pista " + strconv.Quote(strings.TrimSpace(p)), true
		}
	}
	if i := strings.Index(v, " / "); i > 0 {
		esq := strings.TrimSpace(v[:i])
		dir := strings.TrimSpace(v[i+3:])
		if esq != "" && dir != "" && !strings.Contains(dir, " ") && len(dir) >= 6 && temComplexidade(dir) {
			return "formato \"<identidade> / <segredo>\"", true
		}
	}
	return "", false
}

func temComplexidade(s string) bool {
	var digito, naoAlnum bool
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			digito = true
		case (r < 'a' || r > 'z') && (r < 'A' || r > 'Z'):
			naoAlnum = true
		}
	}
	return digito || naoAlnum
}

func ehCommunityDeCatalogo(c string) bool {
	for _, d := range defaultCommunities {
		if strings.EqualFold(c, d) {
			return true
		}
	}
	return false
}
