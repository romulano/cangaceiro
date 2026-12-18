package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"time"
)

const progName = "pgprobe"

var jsonOut bool

func emit(obj map[string]interface{}) {
	if jsonOut {
		b, _ := json.Marshal(obj)
		fmt.Println(string(b))
		return
	}
	if msg, ok := obj["line"]; ok {
		fmt.Println(msg)
	}
}

func main() {
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, `%s - verifica porta PostgreSQL e testa handshake sem senha (trust auth)

Uso:
  %s <host> [flags]

Flags:
  -port int
        Porta TCP do PostgreSQL (default 5432)
  -timeout int
        Timeout em segundos para conexao e leitura (default 3)
  -user string
        Usuario PostgreSQL a usar no StartupMessage (default "postgres")
  -db string
        Banco de dados a usar no StartupMessage (default "postgres")
  -json
        Saida em NDJSON (um objeto JSON por linha) em vez de texto legivel
  -h, --help
        Mostra esta ajuda

Exemplo:
  %s 192.0.2.10 -port 5432 -timeout 2 -user postgres -db postgres -json

Comportamento:
  1) Tenta TCP connect no host:porta.
     - Falha  -> imprime 'CLOSED host:port erro' e sai com codigo 1.
     - Sucesso -> imprime 'TCP-CONNECT-OK host:port'.
  2) Envia um StartupMessage do protocolo PostgreSQL v3 com o usuario/banco
     informados (sem senha).
  3) Le a resposta (ate 512 bytes, com timeout) e classifica:
     - 'R' (AuthenticationRequest):
         code 0 -> OPEN-NOAUTH: autenticacao aceita sem senha
         code 3 -> OPEN-AUTHREQUIRED: cleartext password
         code 5 -> OPEN-AUTHREQUIRED: md5 password
         outro -> OPEN-AUTHREQUIRED: auth code N
     - 'E' (ErrorResponse) -> OPEN-ERROR: <bytes em hex>
     - sem resposta / timeout / EOF -> OPEN-NORESPONSE: porta aceitou TCP mas nao respondeu ao protocolo
  Sai com codigo 0 sempre que a porta TCP estiver aberta (mesmo sem auth
  bem-sucedida), e com codigo 1 somente quando a porta estiver fechada.
`, progName, progName, progName)
	}

	port := flag.Int("port", 5432, "Porta TCP do PostgreSQL")
	timeoutSec := flag.Int("timeout", 3, "Timeout em segundos para conexao e leitura")
	user := flag.String("user", "postgres", "Usuario PostgreSQL a usar no StartupMessage")
	db := flag.String("db", "postgres", "Banco de dados a usar no StartupMessage")
	flag.BoolVar(&jsonOut, "json", false, "Saida em NDJSON (um objeto JSON por linha)")
	flag.Parse()

	args := flag.Args()
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "erro: informe exatamente um host como argumento posicional")
		flag.Usage()
		os.Exit(2)
	}
	host := args[0]

	if *port <= 0 || *port > 65535 {
		fmt.Fprintln(os.Stderr, "erro: -port invalido")
		os.Exit(2)
	}
	if *timeoutSec <= 0 {
		fmt.Fprintln(os.Stderr, "erro: -timeout deve ser > 0")
		os.Exit(2)
	}

	timeout := time.Duration(*timeoutSec) * time.Second
	addr := fmt.Sprintf("%s:%d", host, *port)

	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		emit(map[string]interface{}{
			"event":  "closed",
			"host":   host,
			"port":   *port,
			"status": "CLOSED",
			"error":  err.Error(),
			"line":   fmt.Sprintf("CLOSED %s %v", addr, err),
		})
		os.Exit(1)
	}
	defer conn.Close()

	emit(map[string]interface{}{
		"event":  "tcp_connect_ok",
		"host":   host,
		"port":   *port,
		"status": "TCP-CONNECT-OK",
		"line":   fmt.Sprintf("TCP-CONNECT-OK %s", addr),
	})

	var body bytes.Buffer
	body.WriteString("user\x00")
	body.WriteString(*user)
	body.WriteByte(0)
	body.WriteString("database\x00")
	body.WriteString(*db)
	body.WriteByte(0)
	body.WriteByte(0)

	bodyBytes := body.Bytes()
	totalLen := int32(len(bodyBytes) + 8)

	var pkt bytes.Buffer
	binary.Write(&pkt, binary.BigEndian, totalLen)
	binary.Write(&pkt, binary.BigEndian, int32(0x00030000))
	pkt.Write(bodyBytes)

	conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(pkt.Bytes()); err != nil {
		emit(map[string]interface{}{
			"event":  "write_error",
			"host":   host,
			"port":   *port,
			"status": "OPEN-NORESPONSE",
			"error":  err.Error(),
			"line":   "OPEN-NORESPONSE: porta aceitou TCP mas nao respondeu ao protocolo",
		})
		os.Exit(0)
	}

	conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 512)
	n, rerr := conn.Read(buf)

	if n <= 0 || rerr != nil && n == 0 {
		emit(map[string]interface{}{
			"event":  "no_response",
			"host":   host,
			"port":   *port,
			"status": "OPEN-NORESPONSE",
			"line":   "OPEN-NORESPONSE: porta aceitou TCP mas nao respondeu ao protocolo",
		})
		os.Exit(0)
	}

	data := buf[:n]
	switch data[0] {
	case 'R':
		if len(data) < 9 {
			emit(map[string]interface{}{
				"event":  "no_response",
				"host":   host,
				"port":   *port,
				"status": "OPEN-NORESPONSE",
				"line":   "OPEN-NORESPONSE: porta aceitou TCP mas nao respondeu ao protocolo",
			})
			os.Exit(0)
		}
		authCode := binary.BigEndian.Uint32(data[5:9])
		var status, line string
		switch authCode {
		case 0:
			status = "OPEN-NOAUTH"
			line = "OPEN-NOAUTH: autenticacao aceita sem senha"
		case 3:
			status = "OPEN-AUTHREQUIRED"
			line = "OPEN-AUTHREQUIRED: cleartext password"
		case 5:
			status = "OPEN-AUTHREQUIRED"
			line = "OPEN-AUTHREQUIRED: md5 password"
		default:
			status = "OPEN-AUTHREQUIRED"
			line = fmt.Sprintf("OPEN-AUTHREQUIRED: auth code %d", authCode)
		}
		emit(map[string]interface{}{
			"event":     "auth_response",
			"host":      host,
			"port":      *port,
			"status":    status,
			"auth_code": authCode,
			"line":      line,
		})
		os.Exit(0)
	case 'E':
		line := fmt.Sprintf("OPEN-ERROR: %x", data)
		emit(map[string]interface{}{
			"event":   "error_response",
			"host":    host,
			"port":    *port,
			"status":  "OPEN-ERROR",
			"raw_hex": fmt.Sprintf("%x", data),
			"line":    line,
		})
		os.Exit(0)
	default:
		line := fmt.Sprintf("OPEN-UNKNOWN: %x", data)
		emit(map[string]interface{}{
			"event":   "unknown_response",
			"host":    host,
			"port":    *port,
			"status":  "OPEN-UNKNOWN",
			"raw_hex": fmt.Sprintf("%x", data),
			"line":    line,
		})
		os.Exit(0)
	}
}
