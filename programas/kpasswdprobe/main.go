package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

const tool = "kpasswdprobe"

var jsonOut bool

func emit(kind string, f map[string]any) {
	f["kind"] = kind
	f["tool"] = tool
	if jsonOut {
		b, _ := json.Marshal(f)
		fmt.Println(string(b))
		return
	}
	fmt.Printf("[%s] %v\n", kind, f)
}

func logf(format string, a ...any) {
	emit("log", map[string]any{"msg": fmt.Sprintf(format, a...)})
}

func tlv(b []byte) (tag byte, val, rest []byte, ok bool) {
	if len(b) < 2 {
		return
	}
	tag = b[0]
	l := int(b[1])
	i := 2
	if l&0x80 != 0 {
		n := l & 0x7f
		if n == 0 || n > 3 || len(b) < 2+n {
			return
		}
		l = 0
		for k := 0; k < n; k++ {
			l = l<<8 | int(b[2+k])
		}
		i = 2 + n
	}
	if l < 0 || len(b) < i+l {
		return
	}
	return tag, b[i : i+l], b[i+l:], true
}

func asInt(b []byte) int {
	n := 0
	for _, c := range b {
		n = n<<8 | int(c)
	}
	return n
}

func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r > 126 {
			return '.'
		}
		return r
	}, s)
}

func parseKrbErr(b []byte) (map[string]any, bool) {
	tag, v, _, ok := tlv(b)
	if !ok || tag != 0x7e {
		return nil, false
	}
	tag, v, _, ok = tlv(v)
	if !ok || tag != 0x30 {
		return nil, false
	}
	info := map[string]any{}
	for len(v) > 0 {
		t, inner, rest, ok := tlv(v)
		if !ok {
			break
		}
		v = rest
		_, iv, _, ok2 := tlv(inner)
		if !ok2 {
			continue
		}
		switch t {
		case 0xa6:
			info["error_code"] = asInt(iv)
		case 0xa9:
			info["realm"] = clean(string(iv))
		case 0xaa:
			_, sv, _, _ := tlv(inner)
			for len(sv) > 0 {
				t2, i2, r2, ok3 := tlv(sv)
				if !ok3 {
					break
				}
				sv = r2
				if t2 == 0xa1 {
					_, seq, _, _ := tlv(i2)
					var parts []string
					for len(seq) > 0 {
						_, s, r3, ok4 := tlv(seq)
						if !ok4 {
							break
						}
						seq = r3
						parts = append(parts, clean(string(s)))
					}
					info["sname"] = strings.Join(parts, "/")
				}
			}
		case 0xac:
			if len(iv) >= 2 {
				info["result_code"] = asInt(iv[:2])
				if len(iv) > 2 {
					info["message"] = clean(string(iv[2:]))
				}
			}
		}
	}
	return info, true
}

func parseReply(data []byte) (map[string]any, bool) {
	if len(data) >= 6 {
		aplen := int(binary.BigEndian.Uint16(data[4:6]))
		if aplen == 0 {
			if i, ok := parseKrbErr(data[6:]); ok {
				return i, true
			}
		}
	}
	return parseKrbErr(data)
}

func analyze(proto, addr string, data []byte) {
	n := len(data)
	if n > 48 {
		n = 48
	}
	pre := hex.EncodeToString(data[:n])
	info, ok := parseReply(data)
	if !ok {
		emit("finding", map[string]any{
			"sev":    "info",
			"title":  "kpasswd5 responde a requisição vazia sem credencial (" + proto + ")",
			"detail": fmt.Sprintf("%s: resposta de %d bytes não decodificada como KRB-ERROR; início hex: %s", addr, len(data), pre),
		})
		return
	}
	parts := []string{}
	for _, k := range []string{"realm", "sname", "error_code", "result_code", "message"} {
		if v, ok := info[k]; ok {
			parts = append(parts, fmt.Sprintf("%s=%v", k, v))
		}
	}
	emit("finding", map[string]any{
		"sev":    "info",
		"title":  "kpasswd5 expõe KRB-ERROR sem credencial (" + proto + ")",
		"detail": fmt.Sprintf("%s respondeu a uma requisição kpasswd vazia (sem AP-REQ) com KRB-ERROR: %s. Nenhuma senha foi tentada.", addr, strings.Join(parts, "; ")),
		"realm":  info["realm"],
	})
}

func msg() []byte {
	m := make([]byte, 6)
	binary.BigEndian.PutUint16(m[0:], 6)
	binary.BigEndian.PutUint16(m[2:], 1)
	binary.BigEndian.PutUint16(m[4:], 0)
	return m
}

func readFull(c net.Conn, n int) ([]byte, error) {
	buf := make([]byte, n)
	got := 0
	for got < n {
		m, err := c.Read(buf[got:])
		got += m
		if err != nil && got < n {
			return buf[:got], err
		}
	}
	return buf, nil
}

func tcpProbe(host, port string, to time.Duration) {
	addr := net.JoinHostPort(host, port)
	conn, err := net.DialTimeout("tcp", addr, to)
	if err != nil {
		logf("tcp %s sem conexão: %v", addr, err)
		return
	}
	defer conn.Close()
	emit("port", map[string]any{"host": host, "port": port, "proto": "tcp", "service": "kpasswd5"})
	_ = conn.SetDeadline(time.Now().Add(to))
	m := msg()
	framed := make([]byte, 4+len(m))
	binary.BigEndian.PutUint32(framed, uint32(len(m)))
	copy(framed[4:], m)
	if _, err := conn.Write(framed); err != nil {
		logf("tcp %s erro ao enviar: %v", addr, err)
		return
	}
	pfx, err := readFull(conn, 4)
	if err != nil {
		logf("tcp %s conectou mas não respondeu: %v", addr, err)
		return
	}
	n := int(binary.BigEndian.Uint32(pfx))
	if n <= 0 || n > 65535 {
		logf("tcp %s prefixo de tamanho inválido: %d", addr, n)
		return
	}
	body, err := readFull(conn, n)
	if err != nil && len(body) == 0 {
		logf("tcp %s resposta truncada: %v", addr, err)
		return
	}
	analyze("tcp", addr, body)
}

func udpProbe(host, port string, to time.Duration) {
	addr := net.JoinHostPort(host, port)
	conn, err := net.DialTimeout("udp", addr, to)
	if err != nil {
		logf("udp %s erro: %v", addr, err)
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(to))
	if _, err := conn.Write(msg()); err != nil {
		logf("udp %s erro ao enviar: %v", addr, err)
		return
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		logf("udp %s sem resposta (fechada ou filtrada): %v", addr, err)
		return
	}
	emit("port", map[string]any{"host": host, "port": port, "proto": "udp", "service": "kpasswd5"})
	analyze("udp", addr, buf[:n])
}

func main() {
	defer func() {
		if r := recover(); r != nil {
			logf("erro interno recuperado: %v", r)
		}
		os.Exit(0)
	}()
	port := flag.String("port", "464", "porta do kpasswd")
	timeout := flag.Duration("timeout", 4*time.Second, "timeout por conexão/leitura")
	proto := flag.String("proto", "both", "tcp, udp ou both")
	flag.BoolVar(&jsonOut, "json", false, "emite NDJSON em stdout")
	flag.Usage = func() {
		fmt.Println("kpasswdprobe - sonda do serviço kpasswd (Kerberos change-password, RFC 3244)")
		fmt.Println("Envia UMA requisição vazia (sem AP-REQ, sem senha) por protocolo e decodifica o KRB-ERROR devolvido.")
		fmt.Println("Uso: kpasswdprobe [flags] <host|host:porta>   (flags antes do alvo)")
		fmt.Println("  -port     porta (padrão 464)")
		fmt.Println("  -timeout  timeout por conexão/leitura (padrão 4s)")
		fmt.Println("  -proto    tcp, udp ou both (padrão both)")
		fmt.Println("  -json     emite NDJSON (kind: finding|port|log)")
	}
	flag.Parse()
	if flag.NArg() < 1 {
		logf("alvo ausente; use -h")
		return
	}
	host := flag.Arg(0)
	p := *port
	if h, pp, err := net.SplitHostPort(host); err == nil {
		host = h
		p = pp
	}
	switch strings.ToLower(*proto) {
	case "tcp":
		tcpProbe(host, p, *timeout)
	case "udp":
		udpProbe(host, p, *timeout)
	default:
		tcpProbe(host, p, *timeout)
		udpProbe(host, p, *timeout)
	}
}
