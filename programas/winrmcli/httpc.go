package main

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

type authMode int

const (
	authNone authMode = iota
	authBasic
	authNTLM
)

// httpConn é um cliente HTTP/1.1 mínimo sobre UMA conexão persistente. O NTLM via
// HTTP autentica a CONEXÃO (não cada requisição), então o handshake (Type1/2/3) e
// todas as requisições SOAP seguintes TÊM de correr pelo mesmo socket — por isso
// não uso net/http (cujo pool pode trocar de conexão).
type httpConn struct {
	host    string
	port    int
	ssl     bool
	verify  bool
	timeout time.Duration
	path    string

	mode     authMode
	user     string
	domain   string
	ntHash   []byte
	basicB64 string

	conn   net.Conn
	br     *bufio.Reader
	authed bool
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func (h *httpConn) addr() string { return net.JoinHostPort(h.host, strconv.Itoa(h.port)) }

func (h *httpConn) dial() error {
	h.close()
	raw, err := (&net.Dialer{Timeout: h.timeout}).Dial("tcp", h.addr())
	if err != nil {
		return err
	}
	if h.ssl {
		tc := tls.Client(raw, &tls.Config{ServerName: h.host, InsecureSkipVerify: !h.verify})
		if h.timeout > 0 {
			tc.SetDeadline(time.Now().Add(h.timeout))
		}
		if err := tc.Handshake(); err != nil {
			raw.Close()
			return fmt.Errorf("handshake TLS: %w", err)
		}
		h.conn = tc
	} else {
		h.conn = raw
	}
	h.br = bufio.NewReader(h.conn)
	h.authed = false
	return nil
}

func (h *httpConn) close() {
	if h.conn != nil {
		h.conn.Close()
		h.conn = nil
		h.br = nil
		h.authed = false
	}
}

func (h *httpConn) rawRequest(body []byte, authHeader string) (int, map[string][]string, []byte, error) {
	if h.conn == nil {
		if err := h.dial(); err != nil {
			return 0, nil, nil, err
		}
	}
	if h.timeout > 0 {
		h.conn.SetDeadline(time.Now().Add(h.timeout))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "POST %s HTTP/1.1\r\n", h.path)
	fmt.Fprintf(&b, "Host: %s\r\n", h.addr())
	b.WriteString("Connection: keep-alive\r\n")
	b.WriteString("User-Agent: winrm-go/1.0\r\n")
	b.WriteString("Content-Type: application/soap+xml;charset=UTF-8\r\n")
	if authHeader != "" {
		fmt.Fprintf(&b, "Authorization: %s\r\n", authHeader)
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n", len(body))
	if _, err := h.conn.Write([]byte(b.String())); err != nil {
		return 0, nil, nil, err
	}
	if len(body) > 0 {
		if _, err := h.conn.Write(body); err != nil {
			return 0, nil, nil, err
		}
	}
	st, hdr, rb, err := readResponse(h.br)
	if err != nil {
		return st, hdr, rb, err
	}
	// servidor pediu fechamento → não dá para reusar
	if cc := hdr["connection"]; len(cc) > 0 && strings.EqualFold(cc[0], "close") {
		h.close()
	}
	return st, hdr, rb, nil
}

// maxBody limita o corpo HTTP aceito (Content-Length e chunked) para um servidor
// hostil não forçar uma alocação gigante (makeslice panic/OOM) antes da autenticação.
const maxBody = 64 << 20

func readResponse(br *bufio.Reader) (int, map[string][]string, []byte, error) {
	status, err := br.ReadString('\n')
	if err != nil {
		return 0, nil, nil, err
	}
	parts := strings.SplitN(strings.TrimSpace(status), " ", 3)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/") {
		return 0, nil, nil, fmt.Errorf("resposta HTTP inválida: %q", strings.TrimSpace(status))
	}
	code, _ := strconv.Atoi(parts[1])
	headers := map[string][]string{}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return 0, nil, nil, err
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
		headers[k] = append(headers[k], strings.TrimSpace(line[i+1:]))
	}
	var body []byte
	if te := headers["transfer-encoding"]; len(te) > 0 && strings.Contains(strings.ToLower(te[0]), "chunked") {
		body, err = readChunked(br)
		if err != nil {
			return code, headers, nil, err
		}
	} else if cl := headers["content-length"]; len(cl) > 0 {
		n, _ := strconv.Atoi(cl[0])
		if n < 0 || n > maxBody {
			return code, headers, nil, fmt.Errorf("content-length fora do limite: %d", n)
		}
		if n > 0 {
			body = make([]byte, n)
			if _, err := io.ReadFull(br, body); err != nil {
				return code, headers, nil, err
			}
		}
	}
	return code, headers, body, nil
}

func readChunked(br *bufio.Reader) ([]byte, error) {
	var out []byte
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		size, err := strconv.ParseInt(strings.TrimSpace(strings.SplitN(line, ";", 2)[0]), 16, 64)
		if err != nil {
			return nil, fmt.Errorf("chunk inválido: %w", err)
		}
		if size == 0 {
			br.ReadString('\n')
			break
		}
		if size < 0 || size > maxBody || int64(len(out))+size > maxBody {
			return nil, fmt.Errorf("chunk fora do limite: %d", size)
		}
		buf := make([]byte, size)
		if _, err := io.ReadFull(br, buf); err != nil {
			return nil, err
		}
		out = append(out, buf...)
		br.ReadString('\n')
	}
	return out, nil
}

// negotiateToken extrai o token base64 de um header WWW-Authenticate NTLM/Negotiate.
func negotiateToken(values []string) string {
	for _, v := range values {
		for _, scheme := range []string{"NTLM ", "Negotiate "} {
			if strings.HasPrefix(v, scheme) {
				return strings.TrimSpace(v[len(scheme):])
			}
		}
	}
	return ""
}

// post envia um corpo SOAP cuidando da autenticação e reusando a conexão.
func (h *httpConn) post(body []byte) (int, []byte, error) {
	switch h.mode {
	case authBasic:
		st, _, rb, err := h.rawRequest(body, "Basic "+h.basicB64)
		return st, rb, err
	case authNTLM:
		if !h.authed {
			return h.ntlmHandshake(body)
		}
		st, _, rb, err := h.rawRequest(body, "")
		if err != nil {
			h.close() // a conexão caiu: reautentica uma vez
			return h.ntlmHandshake(body)
		}
		return st, rb, nil
	default:
		st, _, rb, err := h.rawRequest(body, "")
		return st, rb, err
	}
}

// ntlmHandshake faz Type1 → 401+Type2 → Type3+primeiro-corpo numa conexão nova, e
// devolve a resposta do corpo. A conexão fica autenticada para os posts seguintes.
func (h *httpConn) ntlmHandshake(firstBody []byte) (int, []byte, error) {
	if err := h.dial(); err != nil {
		return 0, nil, err
	}
	st, hdr, _, err := h.rawRequest(nil, "NTLM "+b64(ntlmType1()))
	if err != nil {
		return 0, nil, fmt.Errorf("negociação NTLM (Type1): %w", err)
	}
	if st != 401 {
		return 0, nil, fmt.Errorf("esperava 401 na negociação NTLM, veio HTTP %d", st)
	}
	tok := negotiateToken(hdr["www-authenticate"])
	if tok == "" {
		return 0, nil, errors.New("servidor não devolveu o desafio NTLM (sem WWW-Authenticate NTLM/Negotiate com token)")
	}
	raw, err := base64.StdEncoding.DecodeString(tok)
	if err != nil {
		return 0, nil, fmt.Errorf("Type2 base64 inválido: %w", err)
	}
	ch, err := parseType2(raw)
	if err != nil {
		return 0, nil, err
	}
	t3, err := ntlmType3(h.ntHash, h.user, h.domain, "WORKSTATION", ch)
	if err != nil {
		return 0, nil, err
	}
	st, _, rb, err := h.rawRequest(firstBody, "NTLM "+b64(t3))
	if err != nil {
		return 0, nil, fmt.Errorf("autenticação NTLM (Type3): %w", err)
	}
	if st == 401 {
		return 0, nil, errors.New("autenticação NTLM recusada (usuário/senha/hash ou domínio inválidos)")
	}
	h.authed = true
	return st, rb, nil
}
