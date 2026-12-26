package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

// adwsprobe testa se o serviço ADWS (Active Directory Web Services) na
// porta 9389/tcp aceita conexão e responde a um handshake MC-NMF
// (.NET Message Framing Protocol). Uso AUTORIZADO apenas.

type event struct {
	Time    string `json:"time"`
	Event   string `json:"event"`
	Host    string `json:"host,omitempty"`
	Port    int    `json:"port,omitempty"`
	Verdict string `json:"verdict,omitempty"`
	Hex     string `json:"hex,omitempty"`
	Bytes   int    `json:"bytes,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

var jsonOut bool

func emit(e event) {
	e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	if jsonOut {
		b, _ := json.Marshal(e)
		fmt.Println(string(b))
		return
	}
	var sb strings.Builder
	sb.WriteString(e.Event)
	if e.Host != "" {
		sb.WriteString(fmt.Sprintf(" host=%s:%d", e.Host, e.Port))
	}
	if e.Verdict != "" {
		sb.WriteString(" verdict=" + e.Verdict)
	}
	if e.Bytes > 0 {
		sb.WriteString(fmt.Sprintf(" bytes=%d", e.Bytes))
	}
	if e.Hex != "" {
		sb.WriteString(" hex=" + e.Hex)
	}
	if e.Detail != "" {
		sb.WriteString(" (" + e.Detail + ")")
	}
	fmt.Println(sb.String())
}

// encode7bit codifica um inteiro no formato "7-bit encoded int" do .NET,
// usado para prefixos de tamanho de strings no MC-NMF.
func encode7bit(n int) []byte {
	var out []byte
	v := uint(n)
	for v >= 0x80 {
		out = append(out, byte(v)|0x80)
		v >>= 7
	}
	out = append(out, byte(v))
	return out
}

// buildPreamble monta um preamble MC-NMF mínimo (version/mode/via/
// known-encoding/preamble-end) direcionado ao endpoint de Enumeration do ADWS.
func buildPreamble(host string, port int) []byte {
	via := fmt.Sprintf("net.tcp://%s:%d/ActiveDirectoryWebServices/Windows/Enumeration", host, port)

	var b []byte
	// VERSION_RECORD: 0x00, major 0x01, minor 0x00
	b = append(b, 0x00, 0x01, 0x00)
	// MODE_RECORD: 0x01, duplex 0x02 (0x01 seria singleton-unsized)
	b = append(b, 0x01, 0x02)
	// VIA_RECORD: 0x02, seguido de string (len 7-bit + UTF8)
	b = append(b, 0x02)
	b = append(b, encode7bit(len(via))...)
	b = append(b, []byte(via)...)
	// KNOWN_ENCODING_RECORD: 0x03, encoding 0x08 (soap1.2 binary) -> usamos 0x06 text/xml utf8
	b = append(b, 0x03, 0x06)
	// PREAMBLE_END_RECORD: 0x0C
	b = append(b, 0x0C)
	return b
}

func main() {
	host := flag.String("host", "", "host/IP do Domain Controller (DC) alvo (obrigatório)")
	port := flag.Int("port", 9389, "porta TCP do ADWS (padrão 9389)")
	kerb := flag.Bool("k", false, "usar Kerberos (não implementado; apenas testa o canal)")
	ccache := flag.String("ccache", "", "caminho para credential cache Kerberos (usado só com -k)")
	timeout := flag.Duration("timeout", 5*time.Second, "timeout de conexão/leitura")
	flag.BoolVar(&jsonOut, "json", false, "saída NDJSON (um objeto JSON por linha)")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "adwsprobe - testa o serviço ADWS (Active Directory Web Services, 9389/tcp)\n")
		fmt.Fprintf(os.Stderr, "Envia um handshake MC-NMF (.NET Message Framing) e verifica a resposta.\n\n")
		fmt.Fprintf(os.Stderr, "Uso:\n  adwsprobe -host <dc> [-port 9389] [-k] [-ccache <path>] [-timeout 5s] [-json]\n\n")
		fmt.Fprintf(os.Stderr, "Flags:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExemplo:\n  adwsprobe -host dc01.corp.exemplo -port 9389 -json\n")
	}
	flag.Parse()

	if *host == "" {
		fmt.Fprintln(os.Stderr, "erro: -host é obrigatório")
		flag.Usage()
		os.Exit(2)
	}

	if *kerb {
		detail := "prosseguindo sem autenticar; apenas canal de transporte"
		if *ccache != "" {
			detail += "; ccache=" + *ccache + " ignorado"
		}
		emit(event{Event: "KERBEROS_NOT_IMPLEMENTED", Detail: detail})
	}

	addr := net.JoinHostPort(*host, fmt.Sprintf("%d", *port))

	// Passo 1: TCP connect.
	conn, err := net.DialTimeout("tcp", addr, *timeout)
	if err != nil {
		emit(event{Event: "TCP_CONNECT_FAILED", Host: *host, Port: *port, Detail: err.Error()})
		os.Exit(1)
	}
	defer conn.Close()
	emit(event{Event: "TCP_CONNECTED", Host: *host, Port: *port})

	// Passo 1b: lê banner não solicitado (curta janela), se houver.
	conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	banner := make([]byte, 64)
	if n, berr := conn.Read(banner); berr == nil && n > 0 {
		emit(event{Event: "UNSOLICITED_BANNER", Bytes: n, Hex: hex.EncodeToString(banner[:n])})
	}

	// Passo 2: envia preamble MC-NMF.
	pre := buildPreamble(*host, *port)
	conn.SetWriteDeadline(time.Now().Add(*timeout))
	if _, werr := conn.Write(pre); werr != nil {
		emit(event{Event: "WRITE_FAILED", Verdict: classify(werr), Detail: werr.Error()})
		os.Exit(1)
	}
	emit(event{Event: "PREAMBLE_SENT", Bytes: len(pre), Hex: hex.EncodeToString(pre)})

	// Passo 3: lê resposta (até 64 bytes).
	conn.SetReadDeadline(time.Now().Add(*timeout))
	buf := make([]byte, 64)
	n, rerr := io.ReadAtLeast(conn, buf, 1)

	switch {
	case n > 0:
		h := hex.EncodeToString(buf[:n])
		emit(event{Event: "RESPONSE", Verdict: "GOT_BYTES", Bytes: n, Hex: h, Detail: interpret(buf[:n])})
	case rerr != nil && isReset(rerr):
		emit(event{Event: "RESPONSE", Verdict: "TCP_RESET", Detail: rerr.Error()})
		os.Exit(1)
	case rerr != nil && isTimeout(rerr):
		emit(event{Event: "RESPONSE", Verdict: "NO_RESPONSE", Detail: "timeout de leitura"})
	default:
		det := ""
		if rerr != nil {
			det = rerr.Error()
		}
		emit(event{Event: "RESPONSE", Verdict: "NO_RESPONSE", Detail: det})
	}
}

// interpret dá uma pista do significado dos primeiros bytes do record MC-NMF.
func interpret(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	switch b[0] {
	case 0x0B:
		return "PREAMBLE_ACK (servidor fala MC-NMF)"
	case 0x07:
		return "FAULT_RECORD"
	case 0x08:
		return "KNOWN_ENCODING/UPGRADE"
	case 0x00:
		return "possível ack/version record"
	}
	return "record type 0x" + hex.EncodeToString(b[:1])
}

func classify(err error) string {
	if isReset(err) {
		return "TCP_RESET"
	}
	if isTimeout(err) {
		return "NO_RESPONSE"
	}
	return "ERROR"
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func isReset(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "reset") || strings.Contains(s, "broken pipe") || errors.Is(err, io.EOF)
}
