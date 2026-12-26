package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Respostas WS-Man de exemplo (createResp e receiveDone vêm de winrm_test.go).
const commandResp = `<?xml version="1.0"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
  xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
 <s:Body><rsp:CommandResponse><rsp:CommandId>CID-1</rsp:CommandId></rsp:CommandResponse></s:Body>
</s:Envelope>`

const deleteResp = `<?xml version="1.0"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body></s:Body></s:Envelope>`

// fakeType2 monta um NTLM Type2 mínimo porém válido (48 bytes, targetInfo vazio).
func fakeType2() []byte {
	b := make([]byte, 48)
	copy(b, ntlmSignature)
	binary.LittleEndian.PutUint32(b[8:], 2)            // MessageType = 2
	binary.LittleEndian.PutUint32(b[20:], 0x00080001)  // flags (unicode|extsec)
	copy(b[24:32], []byte{1, 2, 3, 4, 5, 6, 7, 8})     // serverChallenge
	binary.LittleEndian.PutUint16(b[40:], 0)           // targetInfo len
	binary.LittleEndian.PutUint32(b[44:], 48)          // targetInfo offset
	return b
}

// readReq lê uma requisição HTTP crua (linha + headers + corpo por Content-Length).
func readReq(br *bufio.Reader) (authz string, body []byte, err error) {
	if _, err = br.ReadString('\n'); err != nil { // request line
		return
	}
	cl := 0
	for {
		line, e := br.ReadString('\n')
		if e != nil {
			return authz, body, e
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		i := strings.IndexByte(line, ':')
		if i < 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:i]))
		v := strings.TrimSpace(line[i+1:])
		switch k {
		case "authorization":
			authz = v
		case "content-length":
			cl, _ = strconv.Atoi(v)
		}
	}
	if cl > 0 {
		body = make([]byte, cl)
		_, err = io.ReadFull(br, body)
	}
	return authz, body, err
}

func writeResp(conn net.Conn, status int, extraHdr, body string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %d X\r\n", status)
	b.WriteString("Connection: keep-alive\r\n")
	b.WriteString("Content-Type: application/soap+xml;charset=UTF-8\r\n")
	if extraHdr != "" {
		b.WriteString(extraHdr + "\r\n")
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n", len(body))
	b.WriteString(body)
	_, err := conn.Write([]byte(b.String()))
	return err
}

// TestEndToEndScripted dirige o cliente WinRM real contra um servidor TCP roteirizado
// que encena o handshake NTLM (401+Type2 → 200 no Type3 na MESMA conexão) e o ciclo
// completo Create → Command → Receive(Done) → Delete.
func TestEndToEndScripted(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvErr := make(chan error, 1)
	go func() {
		conn, e := ln.Accept()
		if e != nil {
			srvErr <- e
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		br := bufio.NewReader(conn)

		// 1) Type1 → 401 + Type2 (mesma conexão continua aberta)
		authz, _, e := readReq(br)
		if e != nil {
			srvErr <- fmt.Errorf("req1: %w", e)
			return
		}
		if !strings.HasPrefix(authz, "NTLM ") {
			srvErr <- fmt.Errorf("req1 sem Authorization NTLM: %q", authz)
			return
		}
		if e := writeResp(conn, 401, "WWW-Authenticate: NTLM "+b64(fakeType2()), ""); e != nil {
			srvErr <- e
			return
		}
		// 2) Type3 + corpo do Create → 200 ShellId
		authz, body, e := readReq(br)
		if e != nil {
			srvErr <- fmt.Errorf("req2: %w", e)
			return
		}
		if !strings.HasPrefix(authz, "NTLM ") || !strings.Contains(string(body), "rsp:Shell") {
			srvErr <- fmt.Errorf("req2 inesperada: authz=%q body=%.60s", authz, body)
			return
		}
		writeResp(conn, 200, "", createResp)
		// 3) Command → 200 CommandId (sem reenviar NTLM: a conexão já está autenticada)
		_, body, e = readReq(br)
		if e != nil || !strings.Contains(string(body), "CommandLine") {
			srvErr <- fmt.Errorf("req3 (Command) inesperada: %v / %.60s", e, body)
			return
		}
		writeResp(conn, 200, "", commandResp)
		// 4) Receive → 200 Done (stdout "hello\n", exit 0)
		_, body, e = readReq(br)
		if e != nil || !strings.Contains(string(body), "Receive") {
			srvErr <- fmt.Errorf("req4 (Receive) inesperada: %v / %.60s", e, body)
			return
		}
		writeResp(conn, 200, "", receiveDone)
		// 5) Delete → 200
		if _, _, e = readReq(br); e != nil {
			srvErr <- fmt.Errorf("req5 (Delete): %w", e)
			return
		}
		writeResp(conn, 200, "", deleteResp)
		srvErr <- nil
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	nt := ntlmBytes("password")
	h := &httpConn{
		host: host, port: port, path: "/wsman", timeout: 5 * time.Second,
		mode: authNTLM, user: "admin", domain: "CORP", ntHash: nt[:],
	}
	defer h.close()
	w := &winrmClient{h: h, toURL: "http://" + ln.Addr().String() + "/wsman", opTimeout: 60, cmdTimeout: 5 * time.Second}

	if err := w.openShell(); err != nil {
		t.Fatalf("openShell: %v", err)
	}
	if w.shellID != "SHELL-ABC-123" {
		t.Fatalf("ShellId = %q", w.shellID)
	}
	if !h.authed {
		t.Fatalf("conexão deveria estar autenticada após o handshake NTLM")
	}
	cmdID, err := w.runCommand("powershell.exe", []string{"-EncodedCommand", psEncode("whoami")}, true)
	if err != nil {
		t.Fatalf("runCommand: %v", err)
	}
	if cmdID != "CID-1" {
		t.Fatalf("CommandId = %q", cmdID)
	}
	stdout, _, exit, err := w.receiveOutput(cmdID)
	if err != nil {
		t.Fatalf("receiveOutput: %v", err)
	}
	if string(stdout) != "hello\n" {
		t.Fatalf("stdout = %q", stdout)
	}
	if exit != 0 {
		t.Fatalf("exit = %d", exit)
	}
	if err := w.deleteShell(); err != nil {
		t.Fatalf("deleteShell: %v", err)
	}
	if e := <-srvErr; e != nil {
		t.Fatalf("servidor roteirizado: %v", e)
	}
}
