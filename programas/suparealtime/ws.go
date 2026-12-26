package main

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"
)

const maxFrame = 32 << 20

type wsConn struct {
	conn net.Conn
	r    *bufio.Reader
	mu   sync.Mutex
}

func wsDial(target string, timeout time.Duration) (*wsConn, error) {
	u, err := url.Parse(target)
	if err != nil {
		return nil, err
	}
	secure := u.Scheme == "wss" || u.Scheme == "https"
	host := u.Host
	if u.Port() == "" {
		if secure {
			host += ":443"
		} else {
			host += ":80"
		}
	}

	var conn net.Conn
	d := &net.Dialer{Timeout: timeout}
	if secure {
		conn, err = tls.DialWithDialer(d, "tcp", host, &tls.Config{ServerName: u.Hostname()})
	} else {
		conn, err = d.Dial("tcp", host)
	}
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(timeout))

	keyRaw := make([]byte, 16)
	rand.Read(keyRaw)
	key := base64.StdEncoding.EncodeToString(keyRaw)
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	req := "GET " + path + " HTTP/1.1\r\n" +
		"Host: " + u.Host + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"Origin: https://" + u.Hostname() + "\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		return nil, err
	}

	r := bufio.NewReader(conn)
	statusLine, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	if !strings.Contains(statusLine, "101") {
		return nil, fmt.Errorf("handshake falhou: %s", strings.TrimSpace(statusLine))
	}
	expected := base64.StdEncoding.EncodeToString(sha1sum(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	okAccept := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(line) == "" {
			break
		}
		if strings.HasPrefix(strings.ToLower(line), "sec-websocket-accept:") && strings.Contains(line, expected) {
			okAccept = true
		}
	}
	if !okAccept {
		return nil, fmt.Errorf("Sec-WebSocket-Accept inválido")
	}
	return &wsConn{conn: conn, r: r}, nil
}

func sha1sum(s string) []byte { h := sha1.Sum([]byte(s)); return h[:] }

func (w *wsConn) deadline(d time.Duration) { w.conn.SetDeadline(time.Now().Add(d)) }
func (w *wsConn) close()                   { w.conn.Close() }

func (w *wsConn) writeFrame(opcode byte, payload []byte) error {
	var hdr []byte
	hdr = append(hdr, 0x80|opcode)
	n := len(payload)
	switch {
	case n < 126:
		hdr = append(hdr, 0x80|byte(n))
	case n < 65536:
		hdr = append(hdr, 0x80|126)
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(n))
		hdr = append(hdr, b[:]...)
	default:
		hdr = append(hdr, 0x80|127)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(n))
		hdr = append(hdr, b[:]...)
	}
	maskKey := make([]byte, 4)
	rand.Read(maskKey)
	hdr = append(hdr, maskKey...)
	masked := make([]byte, n)
	for i := 0; i < n; i++ {
		masked[i] = payload[i] ^ maskKey[i%4]
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, err := w.conn.Write(hdr); err != nil {
		return err
	}
	_, err := w.conn.Write(masked)
	return err
}

func (w *wsConn) writeText(p []byte) error { return w.writeFrame(0x1, p) }

func (w *wsConn) readMessage() ([]byte, error) {
	var full []byte
	for {
		b0, err := w.r.ReadByte()
		if err != nil {
			return nil, err
		}
		b1, err := w.r.ReadByte()
		if err != nil {
			return nil, err
		}
		fin := b0&0x80 != 0
		opcode := b0 & 0x0f
		masked := b1&0x80 != 0
		length := uint64(b1 & 0x7f)
		if length == 126 {
			var b [2]byte
			if _, err := io.ReadFull(w.r, b[:]); err != nil {
				return nil, err
			}
			length = uint64(binary.BigEndian.Uint16(b[:]))
		} else if length == 127 {
			var b [8]byte
			if _, err := io.ReadFull(w.r, b[:]); err != nil {
				return nil, err
			}
			length = binary.BigEndian.Uint64(b[:])
		}
		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(w.r, maskKey[:]); err != nil {
				return nil, err
			}
		}
		if length > maxFrame {
			return nil, fmt.Errorf("quadro WS grande demais: %d bytes (máx %d)", length, maxFrame)
		}
		data := make([]byte, length)
		if _, err := io.ReadFull(w.r, data); err != nil {
			return nil, err
		}
		if masked {
			for i := range data {
				data[i] ^= maskKey[i%4]
			}
		}
		switch opcode {
		case 0x8:
			return nil, fmt.Errorf("conexão fechada pelo servidor: %s", string(data))
		case 0x9:
			w.writeFrame(0xA, data)
			continue
		case 0xA:
			continue
		}
		full = append(full, data...)
		if fin {
			return full, nil
		}
	}
}
