package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type rawOpts struct {
	LinhaPedido string
	Linhas      [][2]string
	SemHost     bool
	Literais    []string
	SemUA       bool
}

func montarRaw(s sonda, ua string) ([]byte, error) {
	u, err := url.Parse(s.URL)
	if err != nil {
		return nil, err
	}
	alvo := u.EscapedPath()
	if alvo == "" {
		alvo = "/"
	}
	if u.RawQuery != "" {
		alvo += "?" + u.RawQuery
	}
	met := s.Metodo
	if met == "" {
		met = "GET"
	}
	host := u.Host
	if s.Host != "" {
		host = s.Host
	}
	var b bytes.Buffer
	if s.RawOpts.LinhaPedido != "" {
		b.WriteString(s.RawOpts.LinhaPedido)
		b.WriteString("\r\n")
	} else {
		fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", met, alvo)
	}
	if !s.RawOpts.SemHost {
		fmt.Fprintf(&b, "Host: %s\r\n", host)
	}
	for _, h := range s.RawOpts.Linhas {
		if h[1] == "" {
			fmt.Fprintf(&b, "%s:\r\n", h[0])
			continue
		}
		fmt.Fprintf(&b, "%s: %s\r\n", h[0], h[1])
	}
	for _, h := range s.Hdrs {
		fmt.Fprintf(&b, "%s: %s\r\n", h[0], h[1])
	}
	for _, l := range s.RawOpts.Literais {
		b.WriteString(l)
		b.WriteString("\r\n")
	}
	if s.Cookie != "" {
		fmt.Fprintf(&b, "Cookie: %s\r\n", s.Cookie)
	}
	if !s.RawOpts.SemUA {
		fmt.Fprintf(&b, "User-Agent: %s\r\n", ua)
	}
	b.WriteString("Accept: */*\r\n")
	if len(s.Corpo) > 0 {
		fmt.Fprintf(&b, "Content-Type: application/x-www-form-urlencoded\r\n")
		fmt.Fprintf(&b, "Content-Length: %s\r\n", strconv.Itoa(len(s.Corpo)))
	}
	b.WriteString("Connection: close\r\n\r\n")
	b.Write(s.Corpo)
	return b.Bytes(), nil
}

func (c *cliente) fazerRaw(ctx context.Context, s sonda) (*resposta, error) {
	u, err := url.Parse(s.URL)
	if err != nil {
		return nil, err
	}
	porta := u.Port()
	if porta == "" {
		if u.Scheme == "https" {
			porta = "443"
		} else {
			porta = "80"
		}
	}
	destino := net.JoinHostPort(u.Hostname(), porta)
	if s.IP != "" {
		destino = net.JoinHostPort(s.IP, porta)
	}
	pedido, err := montarRaw(s, c.ua)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: c.timeout}
	conn, err := d.DialContext(ctx, "tcp", destino)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if u.Scheme == "https" {
		tc := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), InsecureSkipVerify: c.inseguro})
		tc.SetDeadline(time.Now().Add(c.timeout))
		if err := tc.Handshake(); err != nil {
			return nil, err
		}
		tc.SetDeadline(time.Time{})
		conn = tc
	}
	t0 := time.Now()
	conn.SetDeadline(time.Now().Add(c.timeout))
	if _, err := conn.Write(pedido); err != nil {
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, int64(c.maxBody)))
	n, _ := io.Copy(io.Discard, resp.Body)
	r := &resposta{Status: resp.StatusCode, Hdr: resp.Header, Corpo: b,
		MS: int(time.Since(t0).Milliseconds()), IP: s.IP, Bytes: len(b) + int(n)}
	c.contarFreio(r)
	return r, nil
}

func dobra(nome, v1, v2 string) string {
	return fmt.Sprintf("%s: %s\r\n\t%s", nome, v1, v2)
}

func temCRLF(s string) bool { return strings.ContainsAny(s, "\r\n") }
