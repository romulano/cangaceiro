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
	"time"
)

var asJSON bool

func emit(kind string, f map[string]any) {
	f["kind"] = kind
	f["tool"] = "tdsprelogin"
	if asJSON {
		b, _ := json.Marshal(f)
		fmt.Println(string(b))
		return
	}
	fmt.Printf("[%s] %v\n", kind, f)
}

type opt struct {
	tok  byte
	data []byte
}

func buildPrelogin() []byte {
	opts := []opt{
		{0, []byte{0, 0, 0, 0, 0, 0}},
		{1, []byte{0}},
		{2, []byte{0}},
		{3, []byte{0, 0, 0, 0}},
		{4, []byte{0}},
	}
	off := len(opts)*5 + 1
	var table, data []byte
	for _, o := range opts {
		l := len(o.data)
		table = append(table, o.tok, byte(off>>8), byte(off), byte(l>>8), byte(l))
		data = append(data, o.data...)
		off += l
	}
	table = append(table, 0xFF)
	payload := append(table, data...)
	total := len(payload) + 8
	hdr := []byte{0x12, 0x01, byte(total >> 8), byte(total), 0, 0, 1, 0}
	return append(hdr, payload...)
}

func versionName(major, minor byte) string {
	switch {
	case major == 16:
		return "SQL Server 2022"
	case major == 15:
		return "SQL Server 2019"
	case major == 14:
		return "SQL Server 2017"
	case major == 13:
		return "SQL Server 2016"
	case major == 12:
		return "SQL Server 2014"
	case major == 11:
		return "SQL Server 2012"
	case major == 10 && minor >= 50:
		return "SQL Server 2008 R2"
	case major == 10:
		return "SQL Server 2008"
	case major == 9:
		return "SQL Server 2005"
	}
	return "versao desconhecida"
}

func encName(e int) string {
	switch e {
	case 0:
		return "OFF (so o login e cifrado)"
	case 1:
		return "ON"
	case 2:
		return "NOT_SUP (sem TLS)"
	case 3:
		return "REQ (TLS obrigatorio)"
	}
	return "desconhecido"
}

func main() {
	port := flag.Int("port", 1433, "porta TCP do SQL Server")
	timeout := flag.Duration("timeout", 5*time.Second, "limite de conexao e leitura")
	flag.BoolVar(&asJSON, "json", false, "emite NDJSON em stdout, um evento por linha")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "tdsprelogin: sonda TDS pre-login de ms-sql-s. Sem credencial, sem escrita, sem brute force.")
		fmt.Fprintln(os.Stderr, "Informa se o servico e SQL Server, versao e politica de criptografia. NAO testa login sa nem xp_cmdshell.")
		fmt.Fprintln(os.Stderr, "uso: tdsprelogin [-port N] [-timeout 5s] [-json] host")
		flag.PrintDefaults()
	}
	flag.Parse()
	host := flag.Arg(0)
	if host == "" {
		flag.Usage()
		os.Exit(2)
	}
	addr := net.JoinHostPort(host, strconv.Itoa(*port))

	conn, err := net.DialTimeout("tcp", addr, *timeout)
	if err != nil {
		emit("log", map[string]any{"host": host, "port": *port, "msg": "conexao falhou: " + err.Error()})
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(*timeout))

	if _, err := conn.Write(buildPrelogin()); err != nil {
		emit("log", map[string]any{"host": host, "port": *port, "msg": "envio do pre-login falhou: " + err.Error()})
		return
	}
	hdr := make([]byte, 8)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		emit("log", map[string]any{"host": host, "port": *port, "msg": "sem resposta TDS: " + err.Error()})
		return
	}
	if hdr[0] != 0x04 {
		emit("log", map[string]any{"host": host, "port": *port, "msg": fmt.Sprintf("resposta nao e TDS (primeiro byte 0x%02x)", hdr[0])})
		return
	}
	n := int(binary.BigEndian.Uint16(hdr[2:4]))
	if n < 8 || n > 4096 {
		emit("log", map[string]any{"host": host, "port": *port, "msg": "tamanho de pacote TDS invalido"})
		return
	}
	p := make([]byte, n-8)
	if _, err := io.ReadFull(conn, p); err != nil {
		emit("log", map[string]any{"host": host, "port": *port, "msg": "pacote TDS truncado: " + err.Error()})
		return
	}

	var major, minor byte
	var build uint16
	enc := -1
	haveVer := false
	for i := 0; i < len(p); {
		tok := p[i]
		if tok == 0xFF || i+5 > len(p) {
			break
		}
		off := int(binary.BigEndian.Uint16(p[i+1 : i+3]))
		l := int(binary.BigEndian.Uint16(p[i+3 : i+5]))
		i += 5
		if off+l > len(p) {
			continue
		}
		d := p[off : off+l]
		switch tok {
		case 0:
			if l >= 6 {
				major, minor = d[0], d[1]
				build = binary.BigEndian.Uint16(d[2:4])
				haveVer = true
			}
		case 1:
			if l >= 1 {
				enc = int(d[0])
			}
		}
	}

	emit("port", map[string]any{"host": host, "port": *port, "service": "ms-sql-s", "detail": "resposta TDS pre-login valida"})

	detail := "pre-login TDS respondeu."
	if haveVer {
		detail += fmt.Sprintf(" versao %d.%d.%d (%s).", major, minor, build, versionName(major, minor))
	}
	if enc >= 0 {
		detail += " criptografia: " + encName(enc) + "."
	}
	detail += " Login sa/xp_cmdshell nao testados por esta sonda."
	emit("finding", map[string]any{
		"host":   host,
		"port":   *port,
		"sev":    "info",
		"title":  "SQL Server exposto e identificado via TDS pre-login",
		"detail": detail,
	})
}
