package main

import (
	"encoding/binary"
	"encoding/hex"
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

const (
	ptypeBind    = 0x0b
	ptypeBindAck = 0x0c
	ptypeBindNak = 0x0d

	ndrUUID    = "8a885d04-1ceb-11c9-9fe8-08002b104860"
	ndrVersion = 2
)

type iface struct {
	name  string
	uuid  string
	major uint16
	minor uint16
}

var ifaces = []iface{
	{"LSARPC", "12345778-1234-abcd-ef00-0123456789ab", 0, 0},
	{"SAMR", "12345778-1234-abcd-ef00-0123456789ac", 1, 0},
}

var nakReasons = map[uint16]string{
	0: "reason_not_specified",
	1: "temporary_congestion",
	2: "local_limit_exceeded",
	3: "called_paddr_unknown",
	4: "protocol_version_not_supported",
	5: "default_context_not_supported",
	6: "user_data_not_readable",
	7: "no_psap_available",
}

type result struct {
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Interface    string `json:"interface"`
	Verdict      string `json:"verdict"`
	PDUType      string `json:"pdu_type,omitempty"`
	RejectReason *int   `json:"reject_reason,omitempty"`
	ReasonText   string `json:"reason_text,omitempty"`
	Detail       string `json:"detail,omitempty"`
	Error        string `json:"error,omitempty"`
}

func uuidWire(s string) ([]byte, error) {
	raw, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(raw) != 16 {
		return nil, fmt.Errorf("uuid invalido: %s", s)
	}
	out := make([]byte, 16)
	out[0], out[1], out[2], out[3] = raw[3], raw[2], raw[1], raw[0]
	out[4], out[5] = raw[5], raw[4]
	out[6], out[7] = raw[7], raw[6]
	copy(out[8:], raw[8:])
	return out, nil
}

func buildBind(f iface, callID uint32) ([]byte, error) {
	abs, err := uuidWire(f.uuid)
	if err != nil {
		return nil, err
	}
	ndr, err := uuidWire(ndrUUID)
	if err != nil {
		return nil, err
	}

	body := make([]byte, 0, 72)
	b2 := make([]byte, 2)
	b4 := make([]byte, 4)

	binary.LittleEndian.PutUint16(b2, 4280)
	body = append(body, b2...)
	binary.LittleEndian.PutUint16(b2, 4280)
	body = append(body, b2...)
	binary.LittleEndian.PutUint32(b4, 0)
	body = append(body, b4...)
	body = append(body, 1, 0, 0, 0)

	binary.LittleEndian.PutUint16(b2, 0)
	body = append(body, b2...)
	body = append(body, 1, 0)

	body = append(body, abs...)
	binary.LittleEndian.PutUint16(b2, f.major)
	body = append(body, b2...)
	binary.LittleEndian.PutUint16(b2, f.minor)
	body = append(body, b2...)

	body = append(body, ndr...)
	binary.LittleEndian.PutUint32(b4, ndrVersion)
	body = append(body, b4...)

	total := 16 + len(body)
	hdr := make([]byte, 16)
	hdr[0] = 5
	hdr[1] = 0
	hdr[2] = ptypeBind
	hdr[3] = 0x03
	hdr[4], hdr[5], hdr[6], hdr[7] = 0x10, 0, 0, 0
	binary.LittleEndian.PutUint16(hdr[8:], uint16(total))
	binary.LittleEndian.PutUint16(hdr[10:], 0)
	binary.LittleEndian.PutUint32(hdr[12:], callID)

	return append(hdr, body...), nil
}

func readPDU(conn net.Conn) ([]byte, error) {
	hdr := make([]byte, 16)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return nil, err
	}
	frag := int(binary.LittleEndian.Uint16(hdr[8:10]))
	if frag < 16 {
		return hdr, nil
	}
	if frag > 65535 {
		frag = 65535
	}
	rest := make([]byte, frag-16)
	n, err := io.ReadFull(conn, rest)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return append(hdr, rest[:n]...), err
	}
	return append(hdr, rest[:n]...), nil
}

func ackContextResult(pdu []byte) (uint16, bool) {
	if len(pdu) < 26 {
		return 0, false
	}
	secLen := int(binary.LittleEndian.Uint16(pdu[24:26]))
	off := 26 + secLen
	off = (off + 3) &^ 3
	if len(pdu) < off+4+2 {
		return 0, false
	}
	return binary.LittleEndian.Uint16(pdu[off+4:]), true
}

func probe(host string, port int, f iface, timeout time.Duration) result {
	r := result{Host: host, Port: port, Interface: f.name}

	pkt, err := buildBind(f, 1)
	if err != nil {
		r.Verdict, r.Error = "ERRO", err.Error()
		return r
	}

	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		r.Verdict, r.Error = "ERRO", err.Error()
		return r
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err := conn.Write(pkt); err != nil {
		r.Verdict, r.Error = "ERRO", "envio: "+err.Error()
		return r
	}

	pdu, err := readPDU(conn)
	if err != nil && len(pdu) < 3 {
		r.Verdict = "ERRO"
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			r.Error = "timeout aguardando resposta"
		} else if errors.Is(err, io.EOF) {
			r.Error = "conexao fechada pelo servidor sem resposta"
		} else {
			r.Error = "leitura: " + err.Error()
		}
		return r
	}

	if pdu[0] != 5 {
		r.Verdict = "ERRO"
		r.Error = fmt.Sprintf("resposta nao e DCE/RPC CO (byte0=0x%02x)", pdu[0])
		return r
	}

	switch pdu[2] {
	case ptypeBindAck:
		r.PDUType = "BIND_ACK"
		r.Verdict = "ACEITO"
		if res, ok := ackContextResult(pdu); ok && res != 0 {
			r.Verdict = "REJEITADO"
			r.Detail = fmt.Sprintf("bind_ack com contexto recusado (result=%d)", res)
		} else if ok {
			r.Detail = "contexto aceito"
		}
	case ptypeBindNak:
		r.PDUType = "BIND_NACK"
		r.Verdict = "REJEITADO"
		if len(pdu) >= 18 {
			reason := binary.LittleEndian.Uint16(pdu[16:18])
			v := int(reason)
			r.RejectReason = &v
			t, ok := nakReasons[reason]
			if !ok {
				t = "desconhecido"
			}
			r.ReasonText = t
		} else {
			r.Detail = "BIND_NACK truncado, sem reject_reason"
		}
	default:
		r.Verdict = "ERRO"
		r.PDUType = fmt.Sprintf("0x%02x", pdu[2])
		r.Error = fmt.Sprintf("pkt_type inesperado 0x%02x", pdu[2])
	}
	return r
}

func human(r result) string {
	base := fmt.Sprintf("host=%s porta=%d interface=%s veredito=%s", r.Host, r.Port, r.Interface, r.Verdict)
	switch r.Verdict {
	case "ACEITO":
		base += " (BIND_ACK: " + r.Interface + " bind anonimo ACEITO)"
	case "REJEITADO":
		if r.RejectReason != nil {
			base += fmt.Sprintf(" reject_reason=%d (%s)", *r.RejectReason, r.ReasonText)
		} else if r.Detail != "" {
			base += " " + r.Detail
		}
	case "ERRO":
		base += " erro=" + r.Error
	}
	return base
}

func main() {
	fs := flag.NewFlagSet("dcerpcbind", flag.ContinueOnError)
	port := fs.Int("port", 135, "porta TCP do alvo (135 epmap, 445 etc.)")
	timeout := fs.Duration("timeout", 5*time.Second, "timeout de rede por teste (ex.: 3s, 500ms)")
	asJSON := fs.Bool("json", false, "saida NDJSON (um objeto JSON por linha)")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `dcerpcbind - sonda bind anonimo DCE/RPC (LSARPC e SAMR) via TCP

Uso:
  dcerpcbind <host> [flags]

Flags:
  -port int        porta TCP do alvo (default 135)
  -timeout dur     timeout de rede por teste (default 5s)
  -json            saida NDJSON, um objeto por linha

Envia um BIND (v5.0, sem autenticacao) por interface, cada um em nova conexao TCP,
e reporta BIND_ACK (ACEITO), BIND_NACK (REJEITADO + reject_reason) ou erro de rede.
Use apenas em alvos que voce esta autorizado a testar.

Exemplo:
  dcerpcbind alvo.exemplo -port 135 -timeout 3s -json
`)
	}

	args := os.Args[1:]
	host := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		host, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(2)
	}
	if host == "" && fs.NArg() > 0 {
		host = fs.Arg(0)
	}
	if host == "" || fs.NArg() > 1 || (fs.NArg() == 1 && fs.Arg(0) != host) {
		fmt.Fprintln(os.Stderr, "erro: informe exatamente um host")
		fs.Usage()
		os.Exit(2)
	}
	if *port < 1 || *port > 65535 {
		fmt.Fprintln(os.Stderr, "erro: -port deve estar entre 1 e 65535")
		os.Exit(2)
	}
	if *timeout <= 0 {
		fmt.Fprintln(os.Stderr, "erro: -timeout deve ser positivo")
		os.Exit(2)
	}

	enc := json.NewEncoder(os.Stdout)
	anyErr := false
	for _, f := range ifaces {
		r := probe(host, *port, f, *timeout)
		if r.Verdict == "ERRO" {
			anyErr = true
		}
		if *asJSON {
			_ = enc.Encode(r)
		} else {
			fmt.Println(human(r))
		}
	}
	if anyErr {
		os.Exit(1)
	}
}
