// dcebindany testa um bind DCE/RPC anônimo contra uma interface arbitrária.
// Uso exclusivo em ambientes com autorização.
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
	exitAccepted = 0
	exitRejected = 1
	exitUsage    = 2
	exitError    = 3

	ptypeFault   = 3
	ptypeBind    = 11
	ptypeBindAck = 12
	ptypeBindNak = 13

	headerLen = 16
	callID    = 1
	maxFrag   = 4280

	ndrUUID = "8a885d04-1ceb-11c9-9fe8-08002b104860"
)

type result struct {
	Event        string  `json:"event"`
	Time         string  `json:"time"`
	Host         string  `json:"host"`
	Port         int     `json:"port"`
	UUID         string  `json:"uuid"`
	Version      string  `json:"version"`
	Status       string  `json:"status"`
	Accepted     bool    `json:"accepted"`
	Response     string  `json:"response,omitempty"`
	ResultCode   *uint16 `json:"result_code,omitempty"`
	ReasonCode   *uint16 `json:"reason_code,omitempty"`
	FaultStatus  string  `json:"fault_status,omitempty"`
	Reason       string  `json:"reason,omitempty"`
	SecondaryAdr string  `json:"secondary_address,omitempty"`
	Error        string  `json:"error,omitempty"`
	ElapsedMS    int64   `json:"elapsed_ms"`
}

// parseUUID converte o formato 8-4-4-4-12 para a codificação DCE little-endian.
func parseUUID(s string) ([16]byte, error) {
	var u [16]byte
	parts := strings.Split(s, "-")
	sizes := []int{8, 4, 4, 4, 12}
	if len(parts) != len(sizes) {
		return u, fmt.Errorf("UUID inválido %q: esperado formato 8-4-4-4-12", s)
	}
	for i, p := range parts {
		if len(p) != sizes[i] {
			return u, fmt.Errorf("UUID inválido %q: grupo %d tem %d caracteres, esperado %d", s, i+1, len(p), sizes[i])
		}
	}
	raw, err := hex.DecodeString(strings.Join(parts, ""))
	if err != nil {
		return u, fmt.Errorf("UUID inválido %q: %v", s, err)
	}
	binary.LittleEndian.PutUint32(u[0:], binary.BigEndian.Uint32(raw[0:]))
	binary.LittleEndian.PutUint16(u[4:], binary.BigEndian.Uint16(raw[4:]))
	binary.LittleEndian.PutUint16(u[6:], binary.BigEndian.Uint16(raw[6:]))
	copy(u[8:], raw[8:])
	return u, nil
}

// parseVersion aceita "major" ou "major.minor".
func parseVersion(s string) (major, minor uint16, err error) {
	maj, min, hasMinor := strings.Cut(s, ".")
	a, err := strconv.ParseUint(maj, 10, 16)
	if err != nil {
		return 0, 0, fmt.Errorf("versão inválida %q: use major.minor (0-65535)", s)
	}
	var b uint64
	if hasMinor {
		b, err = strconv.ParseUint(min, 10, 16)
		if err != nil {
			return 0, 0, fmt.Errorf("versão inválida %q: use major.minor (0-65535)", s)
		}
	}
	return uint16(a), uint16(b), nil
}

func buildBind(iface, ndr [16]byte, major, minor uint16) []byte {
	le := binary.LittleEndian
	b := make([]byte, 0, 72)

	// Cabeçalho comum
	b = append(b, 5, 0, ptypeBind, 0x03) // PFC_FIRST_FRAG | PFC_LAST_FRAG
	b = append(b, 0x10, 0, 0, 0)         // little-endian, ASCII, IEEE
	b = le.AppendUint16(b, 0)            // frag_length, preenchido no final
	b = le.AppendUint16(b, 0)            // auth_length = 0: bind anônimo
	b = le.AppendUint32(b, callID)

	// Corpo do BIND
	b = le.AppendUint16(b, maxFrag)
	b = le.AppendUint16(b, maxFrag)
	b = le.AppendUint32(b, 0)  // assoc_group_id
	b = append(b, 1, 0, 0, 0)  // um presentation context
	b = le.AppendUint16(b, 0)  // p_cont_id
	b = append(b, 1, 0)        // uma transfer syntax
	b = append(b, iface[:]...) // abstract syntax
	b = le.AppendUint16(b, major)
	b = le.AppendUint16(b, minor)
	b = append(b, ndr[:]...)
	b = le.AppendUint32(b, 2)

	le.PutUint16(b[8:], uint16(len(b)))
	return b
}

func byteOrder(pdu []byte) binary.ByteOrder {
	if pdu[4]&0xF0 == 0x10 {
		return binary.LittleEndian
	}
	return binary.BigEndian
}

func readPDU(r io.Reader) ([]byte, error) {
	hdr := make([]byte, headerLen)
	if n, err := io.ReadFull(r, hdr); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("conexão encerrada pelo servidor sem resposta")
		}
		return nil, fmt.Errorf("lendo cabeçalho (%d de %d bytes): %w", n, headerLen, err)
	}
	if hdr[0] != 5 {
		return nil, fmt.Errorf("resposta não é DCE/RPC v5 (primeiros bytes: %x)", hdr[:4])
	}
	fragLen := int(byteOrder(hdr).Uint16(hdr[8:]))
	if fragLen < headerLen {
		return nil, fmt.Errorf("frag_length inválido: %d", fragLen)
	}
	pdu := make([]byte, fragLen)
	copy(pdu, hdr)
	if _, err := io.ReadFull(r, pdu[headerLen:]); err != nil {
		return nil, fmt.Errorf("lendo corpo do PDU (%d bytes esperados): %w", fragLen-headerLen, err)
	}
	return pdu, nil
}

func lookup(names []string, code uint16) string {
	if int(code) < len(names) {
		return names[code]
	}
	return "desconhecido"
}

var resultNames = []string{
	"acceptance",
	"user_rejection",
	"provider_rejection",
	"negotiate_ack",
}

var contextReasons = []string{
	"reason_not_specified",
	"abstract_syntax_not_supported (interface/versão não registrada neste endpoint)",
	"proposed_transfer_syntaxes_not_supported",
	"local_limit_exceeded",
}

var nakReasons = []string{
	"reason_not_specified",
	"temporary_congestion",
	"local_limit_exceeded",
	"called_paddr_unknown",
	"protocol_version_not_supported",
	"default_context_not_supported",
	"user_data_not_readable",
	"no_psap_available",
	"authentication_type_not_recognized",
	"invalid_checksum",
}

func parseResponse(pdu []byte, r *result) error {
	bo := byteOrder(pdu)
	if id := bo.Uint32(pdu[12:]); id != callID {
		return fmt.Errorf("call_id inesperado: %d", id)
	}

	switch pdu[2] {
	case ptypeBindAck:
		r.Response = "bind_ack"
		if len(pdu) < 26 {
			return errors.New("BIND_ACK truncado")
		}
		addrLen := int(bo.Uint16(pdu[24:]))
		end := 26 + addrLen
		off := (end + 3) &^ 3 // a lista de resultados é alinhada em 4 bytes
		if off+8 > len(pdu) {
			return errors.New("BIND_ACK truncado: lista de resultados ausente")
		}
		r.SecondaryAdr = strings.TrimRight(string(pdu[26:end]), "\x00")
		if pdu[off] == 0 {
			return errors.New("BIND_ACK sem resultados de contexto")
		}
		code := bo.Uint16(pdu[off+4:])
		r.ResultCode = &code
		if code == 0 {
			r.Accepted = true
			r.Status = "accepted"
			return nil
		}
		reason := bo.Uint16(pdu[off+6:])
		r.ReasonCode = &reason
		r.Status = "rejected"
		r.Reason = lookup(resultNames, code) + ": " + lookup(contextReasons, reason)
		return nil

	case ptypeBindNak:
		r.Response = "bind_nak"
		if len(pdu) < 18 {
			return errors.New("BIND_NAK truncado")
		}
		reason := bo.Uint16(pdu[16:])
		r.ReasonCode = &reason
		r.Status = "rejected"
		r.Reason = lookup(nakReasons, reason)
		return nil

	case ptypeFault:
		r.Response = "fault"
		if len(pdu) < 28 {
			return errors.New("FAULT truncado")
		}
		r.FaultStatus = fmt.Sprintf("0x%08x", bo.Uint32(pdu[24:]))
		r.Status = "rejected"
		r.Reason = "servidor respondeu FAULT " + r.FaultStatus
		return nil
	}
	return fmt.Errorf("tipo de PDU inesperado: %d", pdu[2])
}

func probe(addr string, packet []byte, timeout time.Duration, r *result) error {
	// Um único prazo cobre conexão, envio e leitura.
	deadline := time.Now().Add(timeout)
	d := net.Dialer{Deadline: deadline}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return fmt.Errorf("conexão: %w", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("definindo timeout: %w", err)
	}
	if _, err := conn.Write(packet); err != nil {
		return fmt.Errorf("enviando BIND: %w", err)
	}
	pdu, err := readPDU(conn)
	if err != nil {
		return err
	}
	return parseResponse(pdu, r)
}

func printHuman(r *result) {
	target := fmt.Sprintf("%s %s v%s", net.JoinHostPort(r.Host, strconv.Itoa(r.Port)), r.UUID, r.Version)
	switch r.Status {
	case "accepted":
		fmt.Printf("[+] %s: BIND_ACK, bind anônimo aceito (result=0)", target)
		if r.SecondaryAdr != "" {
			fmt.Printf(" sec_addr=%q", r.SecondaryAdr)
		}
		fmt.Println()
	case "rejected":
		fmt.Printf("[-] %s: %s, bind rejeitado", target, strings.ToUpper(r.Response))
		if r.ResultCode != nil {
			fmt.Printf(" result=%d", *r.ResultCode)
		}
		if r.ReasonCode != nil {
			fmt.Printf(" reason=%d", *r.ReasonCode)
		}
		fmt.Printf(" (%s)\n", r.Reason)
	default:
		fmt.Printf("[!] %s: erro: %s\n", target, r.Error)
	}
}

func usage(fs *flag.FlagSet) {
	fmt.Fprint(fs.Output(), `dcebindany - testa bind DCE/RPC anônimo contra uma interface (uso autorizado)

Uso:
  dcebindany [flags] <host> <port> <uuid> [<version>]

Argumentos:
  host      nome ou IP do alvo
  port      porta TCP do endpoint RPC (1-65535)
  uuid      UUID da interface, formato 8-4-4-4-12
  version   versão major.minor da interface (default 1.0)

Flags (podem vir antes ou depois dos argumentos):
`)
	fs.PrintDefaults()
	fmt.Fprint(fs.Output(), `
Exemplo:
  dcebindany -timeout 3s -json dc01.exemplo 49667 e3514235-4b06-11d1-ab04-00c04fc2dcd2 4.0

Códigos de saída:
  0 aceito | 1 rejeitado | 2 erro de uso | 3 erro de rede ou parse
`)
}

func run(args []string) int {
	fs := flag.NewFlagSet("dcebindany", flag.ContinueOnError)
	timeout := fs.Duration("timeout", 5*time.Second, "prazo total da operação de rede (ex.: 500ms, 5s)")
	jsonOut := fs.Bool("json", false, "imprime o resultado em NDJSON")
	fs.Usage = func() { usage(fs) }

	// O pacote flag para no primeiro posicional; o laço aceita flags em qualquer posição.
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return exitUsage
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}

	fail := func(msg string) int {
		fmt.Fprintf(os.Stderr, "erro de uso: %s\nVeja dcebindany -h\n", msg)
		return exitUsage
	}
	if len(pos) < 3 || len(pos) > 4 {
		return fail("esperado <host> <port> <uuid> [<version>]")
	}
	if *timeout <= 0 {
		return fail("-timeout deve ser maior que zero")
	}
	host := strings.TrimSuffix(strings.TrimPrefix(pos[0], "["), "]")
	if host == "" {
		return fail("host vazio")
	}
	port, err := strconv.Atoi(pos[1])
	if err != nil || port < 1 || port > 65535 {
		return fail(fmt.Sprintf("porta inválida %q", pos[1]))
	}
	iface, err := parseUUID(pos[2])
	if err != nil {
		return fail(err.Error())
	}
	version := "1.0"
	if len(pos) == 4 {
		version = pos[3]
	}
	major, minor, err := parseVersion(version)
	if err != nil {
		return fail(err.Error())
	}
	ndr, err := parseUUID(ndrUUID)
	if err != nil {
		fmt.Fprintln(os.Stderr, "erro interno:", err)
		return exitError
	}

	start := time.Now()
	r := &result{
		Event:   "bind_result",
		Time:    start.UTC().Format(time.RFC3339),
		Host:    host,
		Port:    port,
		UUID:    strings.ToLower(pos[2]),
		Version: fmt.Sprintf("%d.%d", major, minor),
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	if err := probe(addr, buildBind(iface, ndr, major, minor), *timeout, r); err != nil {
		r.Status = "error"
		r.Error = err.Error()
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			r.Error = fmt.Sprintf("timeout após %s: %v", *timeout, err)
		}
	}
	r.ElapsedMS = time.Since(start).Milliseconds()

	if *jsonOut {
		if err := json.NewEncoder(os.Stdout).Encode(r); err != nil {
			fmt.Fprintln(os.Stderr, "erro ao gravar JSON:", err)
			return exitError
		}
	} else {
		printHuman(r)
	}

	switch r.Status {
	case "accepted":
		return exitAccepted
	case "rejected":
		return exitRejected
	}
	return exitError
}

func main() {
	os.Exit(run(os.Args[1:]))
}
