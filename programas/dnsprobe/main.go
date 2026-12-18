package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

const tool = "dnsprobe"

const (
	tA     = 1
	tNS    = 2
	tCNAME = 5
	tSOA   = 6
	tPTR   = 12
	tMX    = 15
	tTXT   = 16
	tAAAA  = 28
	tAXFR  = 252
	cIN    = 1
	cCH    = 3
)

var jsonOut bool

var errShort = errors.New("mensagem DNS truncada ou malformada")

func emit(kind string, f map[string]interface{}) {
	if f == nil {
		f = map[string]interface{}{}
	}
	f["kind"] = kind
	f["tool"] = tool
	if jsonOut {
		b, err := json.Marshal(f)
		if err != nil {
			return
		}
		fmt.Println(string(b))
		return
	}
	switch kind {
	case "finding":
		fmt.Println("["+fmt.Sprint(f["sev"])+"]", f["title"], "-", f["detail"])
	case "port":
		fmt.Println("[porta]", f["host"], f["port"], f["proto"], f["detail"])
	default:
		fmt.Println("[log]", f["msg"])
	}
}

func logf(format string, a ...interface{}) {
	emit("log", map[string]interface{}{"msg": fmt.Sprintf(format, a...)})
}

func clean(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] < 0x20 || b[i] > 0x7e {
			b[i] = '?'
		}
	}
	if len(b) > 300 {
		b = b[:300]
	}
	return string(b)
}

func typeName(t uint16) string {
	switch t {
	case tA:
		return "A"
	case tNS:
		return "NS"
	case tCNAME:
		return "CNAME"
	case tSOA:
		return "SOA"
	case tPTR:
		return "PTR"
	case tMX:
		return "MX"
	case tTXT:
		return "TXT"
	case tAAAA:
		return "AAAA"
	}
	return "TYPE" + strconv.Itoa(int(t))
}

func rcodeName(r int) string {
	switch r {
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
	case 9:
		return "NOTAUTH"
	}
	return "RCODE" + strconv.Itoa(r)
}

func encodeName(name string) ([]byte, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	out := []byte{}
	if name != "" {
		for _, l := range strings.Split(name, ".") {
			if len(l) == 0 || len(l) > 63 {
				return nil, errors.New("nome DNS invalido: " + name)
			}
			out = append(out, byte(len(l)))
			out = append(out, l...)
		}
	}
	out = append(out, 0)
	if len(out) > 255 {
		return nil, errors.New("nome DNS longo demais")
	}
	return out, nil
}

func buildQuery(name string, qtype, qclass uint16, rd, edns bool) ([]byte, uint16, error) {
	n, err := encodeName(name)
	if err != nil {
		return nil, 0, err
	}
	var idb [2]byte
	if _, rerr := rand.Read(idb[:]); rerr != nil {
		now := time.Now().UnixNano()
		idb[0] = byte(now)
		idb[1] = byte(now >> 8)
	}
	id := binary.BigEndian.Uint16(idb[:])
	h := make([]byte, 12)
	binary.BigEndian.PutUint16(h[0:], id)
	var fl uint16
	if rd {
		fl |= 0x0100
	}
	binary.BigEndian.PutUint16(h[2:], fl)
	binary.BigEndian.PutUint16(h[4:], 1)
	if edns {
		binary.BigEndian.PutUint16(h[10:], 1)
	}
	q := append(h, n...)
	q = append(q, byte(qtype>>8), byte(qtype), byte(qclass>>8), byte(qclass))
	if edns {
		q = append(q, 0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0)
	}
	return q, id, nil
}

func readName(b []byte, off int) (string, int, error) {
	var labels []string
	end := -1
	jumps := 0
	for {
		if off < 0 || off >= len(b) {
			return "", 0, errShort
		}
		c := int(b[off])
		if c == 0 {
			off++
			break
		}
		if c&0xC0 == 0xC0 {
			if off+1 >= len(b) {
				return "", 0, errShort
			}
			ptr := (c&0x3F)<<8 | int(b[off+1])
			if end < 0 {
				end = off + 2
			}
			jumps++
			if jumps > 20 {
				return "", 0, errShort
			}
			off = ptr
			continue
		}
		if c&0xC0 != 0 {
			return "", 0, errShort
		}
		off++
		if off+c > len(b) {
			return "", 0, errShort
		}
		labels = append(labels, string(b[off:off+c]))
		off += c
		if len(labels) > 127 {
			return "", 0, errShort
		}
	}
	if end < 0 {
		end = off
	}
	if len(labels) == 0 {
		return ".", end, nil
	}
	return clean(strings.Join(labels, ".") + "."), end, nil
}

type rr struct {
	name  string
	typ   uint16
	class uint16
	data  string
}

type dnsMsg struct {
	id    uint16
	flags uint16
	rcode int
	qd    int
	an    int
	ns    int
	ar    int
	recs  []rr
	size  int
}

func (m *dnsMsg) answers() []rr {
	n := m.an
	if n > len(m.recs) {
		n = len(m.recs)
	}
	return m.recs[:n]
}

func decodeRData(b []byte, typ uint16, s, l int) string {
	switch typ {
	case tA:
		if l == 4 {
			return net.IP(b[s : s+4]).String()
		}
	case tAAAA:
		if l == 16 {
			return net.IP(b[s : s+16]).String()
		}
	case tNS, tCNAME, tPTR:
		if name, _, err := readName(b, s); err == nil {
			return name
		}
	case tSOA:
		if mname, n, err := readName(b, s); err == nil {
			if rname, _, err2 := readName(b, n); err2 == nil {
				return mname + " " + rname
			}
			return mname
		}
	case tMX:
		if l > 2 {
			if name, _, err := readName(b, s+2); err == nil {
				return name
			}
		}
	case tTXT:
		var parts []string
		i := s
		for i < s+l {
			n := int(b[i])
			i++
			if i+n > s+l {
				break
			}
			parts = append(parts, string(b[i:i+n]))
			i += n
		}
		return clean(strings.Join(parts, " "))
	}
	return fmt.Sprintf("(%d bytes)", l)
}

func parseMsg(b []byte) (*dnsMsg, error) {
	if len(b) < 12 {
		return nil, errShort
	}
	m := &dnsMsg{size: len(b)}
	m.id = binary.BigEndian.Uint16(b[0:])
	m.flags = binary.BigEndian.Uint16(b[2:])
	m.rcode = int(m.flags & 0x000f)
	m.qd = int(binary.BigEndian.Uint16(b[4:]))
	m.an = int(binary.BigEndian.Uint16(b[6:]))
	m.ns = int(binary.BigEndian.Uint16(b[8:]))
	m.ar = int(binary.BigEndian.Uint16(b[10:]))
	off := 12
	for i := 0; i < m.qd; i++ {
		_, n, err := readName(b, off)
		if err != nil {
			return m, nil
		}
		off = n + 4
		if off > len(b) {
			return m, nil
		}
	}
	total := m.an + m.ns + m.ar
	for i := 0; i < total; i++ {
		name, n, err := readName(b, off)
		if err != nil || n+10 > len(b) {
			break
		}
		typ := binary.BigEndian.Uint16(b[n:])
		class := binary.BigEndian.Uint16(b[n+2:])
		rdlen := int(binary.BigEndian.Uint16(b[n+8:]))
		start := n + 10
		if start+rdlen > len(b) {
			break
		}
		m.recs = append(m.recs, rr{name: name, typ: typ, class: class, data: decodeRData(b, typ, start, rdlen)})
		off = start + rdlen
	}
	return m, nil
}

func udpAsk(addr string, q []byte, id uint16, to time.Duration) ([]byte, error) {
	c, err := net.DialTimeout("udp", addr, to)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(to))
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for i := 0; i < 4; i++ {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		if n >= 12 && binary.BigEndian.Uint16(buf[0:]) == id && buf[2]&0x80 != 0 {
			return buf[:n], nil
		}
	}
	return nil, errors.New("resposta UDP com ID inesperado")
}

func tcpAsk(addr string, q []byte, id uint16, to time.Duration) ([]byte, error) {
	c, err := net.DialTimeout("tcp", addr, to)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(to))
	out := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(out, uint16(len(q)))
	copy(out[2:], q)
	if _, err := c.Write(out); err != nil {
		return nil, err
	}
	var lb [2]byte
	if _, err := io.ReadFull(c, lb[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lb[:]))
	if n < 12 {
		return nil, errShort
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c, buf); err != nil {
		return nil, err
	}
	if binary.BigEndian.Uint16(buf[0:]) != id || buf[2]&0x80 == 0 {
		return nil, errors.New("resposta TCP nao corresponde a consulta")
	}
	return buf, nil
}

type prober struct {
	addr string
	to   time.Duration
	udp  bool
	tcp  bool
}

func (p *prober) ask(name string, qtype, qclass uint16, rd, edns bool) (*dnsMsg, int, string, error) {
	q, id, err := buildQuery(name, qtype, qclass, rd, edns)
	if err != nil {
		return nil, 0, "", err
	}
	if p.udp {
		raw, uerr := udpAsk(p.addr, q, id, p.to)
		if uerr == nil {
			m, perr := parseMsg(raw)
			if perr == nil && (m.flags&0x0200 == 0 || !p.tcp) {
				return m, len(q), "udp", nil
			}
		} else if !p.tcp {
			return nil, len(q), "udp", uerr
		}
	}
	if p.tcp {
		raw, terr := tcpAsk(p.addr, q, id, p.to)
		if terr != nil {
			return nil, len(q), "tcp", terr
		}
		m, perr := parseMsg(raw)
		if perr != nil {
			return nil, len(q), "tcp", perr
		}
		return m, len(q), "tcp", nil
	}
	return nil, len(q), "", errors.New("sem transporte DNS disponivel")
}

func main() {
	defer func() {
		if r := recover(); r != nil {
			logf("erro interno recuperado: %v", r)
		}
	}()
	port := flag.Int("port", 53, "porta do servico DNS (udp e tcp)")
	timeout := flag.Duration("timeout", 3*time.Second, "tempo limite por operacao de rede (maximo 30s)")
	zone := flag.String("zone", "", "zona para testar AXFR (se vazio e o alvo for um nome, usa o dominio pai)")
	rname := flag.String("rname", "example.com", "nome de terceiros usado para testar recursao aberta")
	max := flag.Int("max", 5, "maximo de registros do AXFR mostrados como prova")
	flag.BoolVar(&jsonOut, "json", false, "emite NDJSON em stdout, um evento por linha")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "dnsprobe - sonda de servidor DNS (porta 53) sem credencial.")
		fmt.Fprintln(os.Stderr, "Responde: o servico esta exposto e o que entrega a quem chega de fora?")
		fmt.Fprintln(os.Stderr, "Verifica: resposta em UDP e TCP, version.bind/hostname.bind/id.server (CHAOS TXT),")
		fmt.Fprintln(os.Stderr, "recursao aberta (com controle RD=0), fator de amplificacao e AXFR (so a primeira mensagem).")
		fmt.Fprintln(os.Stderr, "Nao escreve no alvo, nao usa wordlist, nao faz brute force.")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "Uso: dnsprobe [flags] <host | host:porta>   (as flags vem ANTES do alvo)")
		flag.PrintDefaults()
	}
	flag.Parse()
	target := strings.TrimSpace(flag.Arg(0))
	if target == "" {
		flag.Usage()
		logf("alvo nao informado")
		return
	}
	host := target
	if h, pp, err := net.SplitHostPort(target); err == nil {
		host = h
		if n, e := strconv.Atoi(pp); e == nil {
			*port = n
		}
	}
	to := *timeout
	if to <= 0 {
		to = 3 * time.Second
	}
	if to > 30*time.Second {
		to = 30 * time.Second
	}
	if *max < 1 {
		*max = 1
	}
	if *max > 50 {
		*max = 50
	}
	addr := net.JoinHostPort(host, strconv.Itoa(*port))
	start := time.Now()
	budget := 12 * to
	over := func() bool { return time.Since(start) > budget }
	logf("sondando DNS em %s (timeout %s)", addr, to)

	p := &prober{addr: addr, to: to}
	q, id, err := buildQuery(".", tNS, cIN, false, false)
	if err != nil {
		logf("falha ao montar consulta: %v", err)
		return
	}
	rawU, errU := udpAsk(addr, q, id, to)
	rawT, errT := tcpAsk(addr, q, id, to)
	report := func(proto string, raw []byte) bool {
		m, perr := parseMsg(raw)
		if perr != nil {
			logf("%s: resposta nao e DNS valido: %v", proto, perr)
			return false
		}
		emit("port", map[string]interface{}{
			"host": host, "port": *port, "proto": proto, "service": "domain",
			"detail": fmt.Sprintf("responde DNS sem credencial (consulta . NS): rcode=%s aa=%v ra=%v respostas=%d bytes=%d",
				rcodeName(m.rcode), m.flags&0x0400 != 0, m.flags&0x0080 != 0, len(m.answers()), m.size),
		})
		return true
	}
	if errU == nil {
		p.udp = report("udp", rawU)
	} else {
		logf("udp: sem resposta DNS: %v", errU)
	}
	if errT == nil {
		p.tcp = report("tcp", rawT)
	} else {
		logf("tcp: sem resposta DNS: %v", errT)
	}
	if !p.udp && !p.tcp {
		logf("nenhuma resposta DNS valida em %s; servico nao confirmado", addr)
		return
	}

	info := map[string]string{}
	for _, n := range []string{"version.bind", "hostname.bind", "id.server"} {
		if over() {
			break
		}
		m, _, proto, aerr := p.ask(n, tTXT, cCH, false, false)
		if aerr != nil {
			logf("%s CH TXT: sem resposta (%v)", n, aerr)
			continue
		}
		var vals []string
		for _, r := range m.answers() {
			if r.typ == tTXT && r.data != "" {
				vals = append(vals, r.data)
			}
		}
		if len(vals) > 0 {
			info[n] = strings.Join(vals, " | ")
			logf("%s CH TXT via %s: %s", n, proto, info[n])
		} else {
			logf("%s CH TXT via %s: rcode=%s sem TXT", n, proto, rcodeName(m.rcode))
		}
	}
	if v := info["version.bind"]; v != "" {
		emit("finding", map[string]interface{}{
			"sev": "info", "host": host, "port": *port,
			"title": "Servidor DNS divulga a versao via version.bind (CHAOS TXT)",
			"detail": fmt.Sprintf("version.bind=[%s] hostname.bind=[%s] id.server=[%s]. Informativo: versao divulgada nao prova vulnerabilidade.",
				v, info["hostname.bind"], info["id.server"]),
		})
	}

	if !over() {
		ctrl := "controle RD=0 sem resposta"
		if cm, _, _, cerr := p.ask(*rname, tA, cIN, false, false); cerr == nil {
			ctrl = fmt.Sprintf("controle RD=0: rcode=%s respostas=%d", rcodeName(cm.rcode), len(cm.answers()))
		}
		m, _, proto, aerr := p.ask(*rname, tA, cIN, true, false)
		if aerr != nil {
			logf("teste de recursao (%s A, RD=1): sem resposta (%v)", *rname, aerr)
		} else {
			ra := m.flags&0x0080 != 0
			aa := m.flags&0x0400 != 0
			ans := m.answers()
			if ra && !aa && m.rcode == 0 && len(ans) > 0 {
				emit("finding", map[string]interface{}{
					"sev": "low", "host": host, "port": *port, "proto": proto,
					"title": "Resolver DNS recursivo aberto a qualquer origem",
					"detail": fmt.Sprintf("consulta %s A com RD=1 via %s voltou RA=1, AA=0, rcode=NOERROR e %d resposta(s) (primeira: %s %s); %s. Qualquer origem usa o servidor como resolver (abuso, amplificacao com origem forjada em UDP).",
						*rname, proto, len(ans), typeName(ans[0].typ), ans[0].data, ctrl),
				})
			} else {
				logf("recursao aberta nao confirmada para %s: ra=%v aa=%v rcode=%s respostas=%d; %s",
					*rname, ra, aa, rcodeName(m.rcode), len(ans), ctrl)
			}
		}
	}

	if !over() {
		m, qlen, proto, aerr := p.ask(".", tNS, cIN, false, true)
		if aerr != nil {
			logf("medida de amplificacao: sem resposta (%v)", aerr)
		} else if qlen > 0 {
			logf("amplificacao (. NS com EDNS 4096) via %s: consulta %d bytes -> resposta %d bytes (fator %.1fx), rcode=%s",
				proto, qlen, m.size, float64(m.size)/float64(qlen), rcodeName(m.rcode))
		}
	}

	z := strings.TrimSuffix(strings.TrimSpace(*zone), ".")
	if z == "" && net.ParseIP(host) == nil {
		labels := strings.Split(strings.Trim(host, "."), ".")
		if len(labels) >= 3 {
			z = strings.Join(labels[1:], ".")
		} else if len(labels) == 2 {
			z = strings.Join(labels, ".")
		}
	}
	switch {
	case z == "":
		logf("AXFR nao testado: alvo e IP e nenhuma zona foi informada (use -zone dominio)")
	case !p.tcp:
		logf("AXFR nao testado: o servico nao respondeu em TCP")
	case over():
		logf("AXFR nao testado: orcamento de tempo esgotado")
	default:
		aq, aid, qerr := buildQuery(z, tAXFR, cIN, false, false)
		if qerr != nil {
			logf("AXFR: zona invalida: %v", qerr)
			break
		}
		raw, terr := tcpAsk(addr, aq, aid, to)
		if terr != nil {
			logf("AXFR de %s: sem resposta (%v)", z, terr)
			break
		}
		m, perr := parseMsg(raw)
		if perr != nil {
			logf("AXFR de %s: resposta invalida (%v)", z, perr)
			break
		}
		ans := m.answers()
		if m.rcode == 0 && len(ans) > 0 && ans[0].typ == tSOA {
			var sample []string
			for i, r := range ans {
				if i >= *max {
					break
				}
				sample = append(sample, r.name+" "+typeName(r.typ)+" "+r.data)
			}
			emit("finding", map[string]interface{}{
				"sev": "med", "host": host, "port": *port, "proto": "tcp", "zone": z,
				"title": "Transferencia de zona (AXFR) aceita sem autenticacao",
				"detail": fmt.Sprintf("AXFR de %s devolveu SOA e %d registro(s) na primeira mensagem; leitura interrompida ai (prova, nao coleta). Amostra: %s",
					z, len(ans), strings.Join(sample, "; ")),
			})
		} else {
			logf("AXFR de %s nao permitido: rcode=%s respostas=%d", z, rcodeName(m.rcode), len(ans))
		}
	}

	logf("sonda concluida em %s", time.Since(start).Round(time.Millisecond))
}
