package main

import (
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

const tool = "nbtprobe"

var jsonOut bool

func emit(kind string, m map[string]interface{}) {
	m["kind"] = kind
	m["tool"] = tool
	if jsonOut {
		b, err := json.Marshal(m)
		if err != nil {
			return
		}
		fmt.Println(string(b))
		return
	}
	txt := ""
	for _, k := range []string{"sev", "title", "msg", "detail"} {
		if v, ok := m[k]; ok {
			txt += fmt.Sprintf(" %v", v)
		}
	}
	fmt.Println(fmt.Sprintf("[%s]%s", kind, txt))
}

func logf(format string, a ...interface{}) {
	emit("log", map[string]interface{}{"msg": fmt.Sprintf(format, a...)})
}

func finding(sev, title, detail string) {
	emit("finding", map[string]interface{}{"sev": sev, "title": title, "detail": detail})
}

func encName(name string, suffix byte) []byte {
	raw := make([]byte, 16)
	for i := range raw {
		raw[i] = ' '
	}
	copy(raw, []byte(strings.ToUpper(name)))
	raw[15] = suffix
	return encRaw(raw)
}

func encRaw(raw []byte) []byte {
	out := []byte{0x20}
	for _, c := range raw {
		out = append(out, 'A'+(c>>4), 'A'+(c&0x0f))
	}
	return append(out, 0)
}

type nbName struct {
	Name   string
	Suffix byte
	Flags  uint16
}

func nbstat(host string, port int, to time.Duration) ([]nbName, string, error) {
	c, err := net.DialTimeout("udp", net.JoinHostPort(host, strconv.Itoa(port)), to)
	if err != nil {
		return nil, "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(to))
	q := []byte{0x13, 0x37, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	raw := make([]byte, 16)
	raw[0] = '*'
	q = append(q, encRaw(raw)...)
	q = append(q, 0, 0, 0x21, 0, 1)
	if _, err := c.Write(q); err != nil {
		return nil, "", err
	}
	buf := make([]byte, 2048)
	n, err := c.Read(buf)
	if err != nil {
		return nil, "", err
	}
	buf = buf[:n]
	if n < 13 || buf[3]&0x0f != 0 || binary.BigEndian.Uint16(buf[6:8]) == 0 {
		return nil, "", fmt.Errorf("resposta NBSTAT vazia ou com erro")
	}
	pos := 12
	for pos < n {
		l := int(buf[pos])
		if l == 0 {
			pos++
			break
		}
		if l&0xC0 == 0xC0 {
			pos += 2
			break
		}
		pos += l + 1
	}
	pos += 10
	if pos >= n {
		return nil, "", fmt.Errorf("resposta NBSTAT truncada")
	}
	cnt := int(buf[pos])
	pos++
	var names []nbName
	for i := 0; i < cnt && pos+18 <= n; i++ {
		nm := strings.TrimRightFunc(string(buf[pos:pos+15]), func(r rune) bool { return r == ' ' || r == 0 })
		names = append(names, nbName{nm, buf[pos+15], binary.BigEndian.Uint16(buf[pos+16 : pos+18])})
		pos += 18
	}
	mac := ""
	if pos+6 <= n {
		m := buf[pos : pos+6]
		mac = fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5])
	}
	return names, mac, nil
}

func negDesc(code byte) string {
	switch code {
	case 0x80:
		return "not listening on called name"
	case 0x81:
		return "not listening for calling name"
	case 0x82:
		return "called name not present"
	case 0x83:
		return "insufficient resources"
	case 0x8f:
		return "unspecified error"
	}
	return fmt.Sprintf("codigo 0x%02x", code)
}

func sessionReq(addr, called string, to time.Duration) (net.Conn, bool, bool, string) {
	c, err := net.DialTimeout("tcp", addr, to)
	if err != nil {
		return nil, false, false, "conexao falhou: " + err.Error()
	}
	c.SetDeadline(time.Now().Add(to))
	pl := append(encName(called, 0x20), encName("NBTPROBE", 0x00)...)
	pkt := append([]byte{0x81, 0, byte(len(pl) >> 8), byte(len(pl))}, pl...)
	if _, err := c.Write(pkt); err != nil {
		c.Close()
		return nil, false, false, "escrita falhou: " + err.Error()
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		c.Close()
		return nil, false, false, "sem resposta NBSS: " + err.Error()
	}
	ln := int(hdr[1]&1)<<16 | int(hdr[2])<<8 | int(hdr[3])
	body := make([]byte, min(ln, 64))
	if len(body) > 0 {
		io.ReadFull(c, body)
	}
	switch hdr[0] {
	case 0x82:
		return c, true, true, "positive session response"
	case 0x83:
		c.Close()
		var code byte
		if len(body) > 0 {
			code = body[0]
		}
		return nil, false, true, "negative session response: " + negDesc(code)
	}
	c.Close()
	return nil, false, false, fmt.Sprintf("resposta nao e NBSS (tipo 0x%02x)", hdr[0])
}

type smbInfo struct {
	SMB1    bool
	Dialect string
	SignEn  bool
	SignReq bool
}

func dialectName(d uint16) string {
	switch d {
	case 0x0202:
		return "SMB 2.0.2"
	case 0x0210:
		return "SMB 2.1"
	case 0x02FF:
		return "SMB2 wildcard (2.x)"
	case 0x0300:
		return "SMB 3.0"
	case 0x0302:
		return "SMB 3.0.2"
	case 0x0311:
		return "SMB 3.1.1"
	}
	return fmt.Sprintf("0x%04x", d)
}

func negotiate(c net.Conn, to time.Duration) (*smbInfo, error) {
	c.SetDeadline(time.Now().Add(to))
	h := []byte{0xff, 'S', 'M', 'B', 0x72, 0, 0, 0, 0, 0x18, 0x53, 0xc8,
		0, 0,
		0, 0, 0, 0, 0, 0, 0, 0,
		0, 0,
		0, 0,
		0xff, 0xfe,
		0, 0,
		0x01, 0}
	var dl []byte
	for _, d := range []string{"NT LM 0.12", "SMB 2.002", "SMB 2.???"} {
		dl = append(dl, 0x02)
		dl = append(dl, []byte(d)...)
		dl = append(dl, 0)
	}
	msg := append(h, 0, byte(len(dl)), byte(len(dl)>>8))
	msg = append(msg, dl...)
	pkt := append([]byte{0, byte(len(msg) >> 16), byte(len(msg) >> 8), byte(len(msg))}, msg...)
	if _, err := c.Write(pkt); err != nil {
		return nil, err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return nil, err
	}
	ln := int(hdr[1]&1)<<16 | int(hdr[2])<<8 | int(hdr[3])
	if hdr[0] != 0 || ln < 36 || ln > 65536 {
		return nil, fmt.Errorf("resposta de negociacao inesperada (tipo 0x%02x, len %d)", hdr[0], ln)
	}
	p := make([]byte, ln)
	if _, err := io.ReadFull(c, p); err != nil {
		return nil, err
	}
	if p[0] == 0xFE && string(p[1:4]) == "SMB" {
		if len(p) < 70 {
			return nil, fmt.Errorf("SMB2 negotiate truncado")
		}
		sm := binary.LittleEndian.Uint16(p[66:68])
		dia := binary.LittleEndian.Uint16(p[68:70])
		return &smbInfo{Dialect: dialectName(dia), SignEn: sm&1 != 0, SignReq: sm&2 != 0}, nil
	}
	if p[0] == 0xFF && string(p[1:4]) == "SMB" {
		if binary.LittleEndian.Uint32(p[5:9]) != 0 {
			return nil, fmt.Errorf("SMB1 negotiate com status de erro")
		}
		wc := int(p[32])
		if wc < 17 || binary.LittleEndian.Uint16(p[33:35]) != 0 {
			return nil, fmt.Errorf("SMB1 sem dialeto NT LM 0.12 aceito")
		}
		sm := p[35]
		return &smbInfo{SMB1: true, Dialect: "NT LM 0.12 (SMB1)", SignEn: sm&0x08 != 0, SignReq: sm&0x10 != 0}, nil
	}
	return nil, fmt.Errorf("resposta nao e SMB")
}

func main() {
	flag.CommandLine.SetOutput(os.Stdout)
	port := flag.Int("port", 139, "porta TCP do NetBIOS Session Service")
	nbport := flag.Int("nbport", 137, "porta UDP do NetBIOS Name Service (NBSTAT)")
	timeout := flag.Duration("timeout", 4*time.Second, "timeout por operacao de rede")
	nonb := flag.Bool("no-nbstat", false, "nao consulta NBSTAT na UDP 137")
	asJSON := flag.Bool("json", false, "emite NDJSON em stdout, um evento por linha")
	flag.Usage = func() {
		fmt.Println("nbtprobe - sonda do NetBIOS Session Service (139/tcp), sem credencial.")
		fmt.Println("Faz: NBSTAT (UDP 137), session request com poucos called names, negociacao SMB (dialeto, SMB1, assinatura).")
		fmt.Println("Nao faz: login, brute force, escrita no alvo.")
		fmt.Println("Uso: nbtprobe [flags] alvo   (as flags vem ANTES do alvo)")
		flag.PrintDefaults()
	}
	flag.Parse()
	jsonOut = *asJSON
	args := flag.Args()
	if len(args) < 1 {
		logf("alvo ausente: use nbtprobe [flags] host")
		return
	}
	host := args[0]
	if h, p, err := net.SplitHostPort(host); err == nil {
		host = h
		if pn, e := strconv.Atoi(p); e == nil {
			*port = pn
		}
	}
	to := *timeout
	addr := net.JoinHostPort(host, strconv.Itoa(*port))

	var names []nbName
	if !*nonb {
		ns, mac, err := nbstat(host, *nbport, to)
		if err != nil {
			logf("NBSTAT em %s/udp sem resposta: %v", strconv.Itoa(*nbport), err)
		} else {
			names = ns
			var parts []string
			for _, n := range ns {
				kind := "unico"
				if n.Flags&0x8000 != 0 {
					kind = "grupo"
				}
				parts = append(parts, fmt.Sprintf("%s<%02x>(%s)", n.Name, n.Suffix, kind))
			}
			finding("info", "NetBIOS Name Service revela tabela de nomes sem autenticacao",
				fmt.Sprintf("NBSTAT em %s:%d devolveu: %s; MAC %s", host, *nbport, strings.Join(parts, ", "), mac))
		}
	}

	cands := []string{"*SMBSERVER"}
	for _, n := range names {
		if n.Flags&0x8000 != 0 || (n.Suffix != 0x20 && n.Suffix != 0x00) || n.Name == "" {
			continue
		}
		dup := false
		for _, x := range cands {
			if strings.EqualFold(x, n.Name) {
				dup = true
			}
		}
		if !dup && len(cands) < 4 {
			cands = append(cands, n.Name)
		}
	}

	var conn net.Conn
	used := ""
	portEmitted := false
	var tried []string
	for _, cn := range cands {
		c, pos, reached, msg := sessionReq(addr, cn, to)
		if !reached {
			logf("%s (called name %s)", msg, cn)
			break
		}
		if !portEmitted {
			portEmitted = true
			emit("port", map[string]interface{}{"host": host, "port": *port, "proto": "tcp", "service": "netbios-ssn", "state": "open", "detail": "NetBIOS Session Service respondeu ao session request"})
		}
		tried = append(tried, fmt.Sprintf("%s: %s", cn, msg))
		if pos {
			conn = c
			used = cn
			break
		}
	}
	if conn == nil {
		if portEmitted {
			finding("info", "NetBIOS Session Service exposto, called names tentados foram recusados",
				fmt.Sprintf("%s respondeu NBSS mas recusou: %s", addr, strings.Join(tried, "; ")))
		} else {
			logf("nenhuma resposta NBSS valida de %s; servico nao confirmado", addr)
		}
		return
	}
	defer conn.Close()
	finding("info", "NetBIOS Session Service aceita sessao sem credencial",
		fmt.Sprintf("%s aceitou session request com called name %s", addr, used))

	info, err := negotiate(conn, to)
	if err != nil {
		logf("negociacao SMB apos sessao NBSS falhou: %v", err)
		return
	}
	finding("info", "Dialeto SMB negociado pela 139",
		fmt.Sprintf("%s negociou %s; assinatura habilitada=%v exigida=%v", addr, info.Dialect, info.SignEn, info.SignReq))
	if info.SMB1 {
		finding("low", "SMB1 ativo na porta 139",
			fmt.Sprintf("%s aceitou a negociacao NT LM 0.12 (SMB1), protocolo legado. Sem prova de exploracao, o que se prova e a exposicao do protocolo.", addr))
	}
	if !info.SignReq {
		finding("low", "Assinatura SMB nao exigida",
			fmt.Sprintf("%s negociou %s sem exigir assinatura de mensagens; requisito de relay para um atacante em posicao de rede. Relay nao foi testado.", addr, info.Dialect))
	}
}
