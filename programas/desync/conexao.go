package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

var conexoesAbertas atomic.Int64

type alvo struct {
	esquema   string
	hostPorta string
	host      string
	caminho   string
}

func parseAlvo(bruto string) (*alvo, error) {
	if !strings.Contains(bruto, "://") {
		bruto = "http://" + bruto
	}
	u, err := url.Parse(bruto)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("esquema %q: só http e https", u.Scheme)
	}
	if u.Host == "" {
		return nil, errors.New("falta o host")
	}
	porta := u.Port()
	if porta == "" {
		porta = "80"
		if u.Scheme == "https" {
			porta = "443"
		}
	}
	cam := u.EscapedPath()
	if cam == "" {
		cam = "/"
	}
	if u.RawQuery != "" {
		cam += "?" + u.RawQuery
	}
	return &alvo{
		esquema:   u.Scheme,
		hostPorta: net.JoinHostPort(u.Hostname(), porta),
		host:      u.Host,
		caminho:   cam,
	}, nil
}

func (a *alvo) url() string { return a.esquema + "://" + a.host + a.caminho }

type conexao struct {
	c     net.Conn
	br    *bufio.Reader
	local string
	alpn  string
	seq   int64
}

func discar(ctx context.Context, a *alvo, o *opcoes, alpn []string) (*conexao, error) {
	d := net.Dialer{Timeout: o.timeout}
	c, err := d.DialContext(ctx, "tcp", a.hostPorta)
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
	}
	cx := &conexao{c: c, local: c.LocalAddr().String(), seq: conexoesAbertas.Add(1)}
	if a.esquema == "https" {
		tc := tls.Client(c, &tls.Config{
			ServerName:         hostSemPorta(a.host),
			InsecureSkipVerify: o.inseguro,
			NextProtos:         alpn,
		})
		if err := tc.SetDeadline(time.Now().Add(o.timeout)); err == nil {
			if err := tc.HandshakeContext(ctx); err != nil {
				c.Close()
				return nil, err
			}
		}
		tc.SetDeadline(time.Time{})
		cx.c = tc
		cx.alpn = tc.ConnectionState().NegotiatedProtocol
	}
	cx.br = bufio.NewReaderSize(cx.c, 64*1024)
	return cx, nil
}

func hostSemPorta(h string) string {
	if x, _, err := net.SplitHostPort(h); err == nil {
		return x
	}
	return h
}

func (cx *conexao) fechar() {
	if cx == nil || cx.c == nil {
		return
	}
	cx.c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	io.Copy(io.Discard, io.LimitReader(cx.br, 1<<20))
	cx.c.Close()
}

func (cx *conexao) escrever(b []byte, prazo time.Duration) error {
	if err := cx.c.SetWriteDeadline(time.Now().Add(prazo)); err != nil {
		return err
	}
	_, err := cx.c.Write(b)
	return err
}

type resposta struct {
	Status  int
	Frase   string
	Cab     [][2]string
	Corpo   []byte
	Bruto   []byte
	Fecha   bool
	Enquadr string
	Dur     time.Duration
}

func (r *resposta) cab(nome string) string {
	if r == nil {
		return ""
	}
	for _, kv := range r.Cab {
		if strings.EqualFold(kv[0], nome) {
			return kv[1]
		}
	}
	return ""
}

func (r *resposta) assinatura() string {
	if r == nil {
		return "sem-resposta"
	}
	h := sha1.Sum(r.Corpo)
	return strconv.Itoa(r.Status) + "|" + hex.EncodeToString(h[:6])
}

func (r *resposta) resumo() string {
	if r == nil {
		return "sem resposta"
	}
	return fmt.Sprintf("%d %s · %d bytes · %s", r.Status, r.Frase, len(r.Corpo), r.Enquadr)
}

var errSemResposta = errors.New("nenhum byte de resposta chegou")

func (cx *conexao) ler(prazo time.Duration, maxCorpo int, semCorpo bool) (*resposta, error) {
	t0 := time.Now()
	if err := cx.c.SetReadDeadline(time.Now().Add(prazo)); err != nil {
		return nil, err
	}
	var bruto bytes.Buffer
	linha, err := lerLinha(cx.br, &bruto)
	if err != nil {
		if bruto.Len() == 0 {
			return nil, errSemResposta
		}
		return nil, err
	}
	r := &resposta{}
	campos := strings.SplitN(strings.TrimRight(linha, "\r\n"), " ", 3)
	if len(campos) < 2 || !strings.HasPrefix(strings.ToUpper(campos[0]), "HTTP/") {
		return nil, fmt.Errorf("linha de status não parece HTTP: %q", trunc(linha, 60))
	}
	r.Status, _ = strconv.Atoi(campos[1])
	if len(campos) == 3 {
		r.Frase = campos[2]
	}
	for {
		l, err := lerLinha(cx.br, &bruto)
		if err != nil {
			return nil, err
		}
		l = strings.TrimRight(l, "\r\n")
		if l == "" {
			break
		}
		i := strings.IndexByte(l, ':')
		if i < 0 {
			r.Cab = append(r.Cab, [2]string{l, ""})
			continue
		}
		r.Cab = append(r.Cab, [2]string{strings.TrimSpace(l[:i]), strings.TrimSpace(l[i+1:])})
	}
	r.Fecha = strings.Contains(strings.ToLower(r.cab("Connection")), "close")

	semCorpoPorStatus := r.Status/100 == 1 || r.Status == 204 || r.Status == 304
	switch {
	case semCorpo || semCorpoPorStatus:
		r.Enquadr = "vazio"
	case strings.Contains(strings.ToLower(r.cab("Transfer-Encoding")), "chunked"):
		r.Enquadr = "chunked"
		if err := lerChunked(cx.br, &bruto, r, maxCorpo); err != nil {
			r.Bruto = bruto.Bytes()
			r.Dur = time.Since(t0)
			return r, err
		}
	case r.cab("Content-Length") != "":
		n, err := strconv.Atoi(strings.TrimSpace(r.cab("Content-Length")))
		if err != nil || n < 0 {
			return nil, fmt.Errorf("Content-Length inválido: %q", r.cab("Content-Length"))
		}
		r.Enquadr = "content-length"
		if err := lerN(cx.br, &bruto, r, n, maxCorpo); err != nil {
			r.Bruto = bruto.Bytes()
			r.Dur = time.Since(t0)
			return r, err
		}
	default:
		r.Enquadr = "eof"
		cx.c.SetReadDeadline(time.Now().Add(min(prazo, 2*time.Second)))
		b, _ := io.ReadAll(io.LimitReader(cx.br, int64(maxCorpo)))
		bruto.Write(b)
		r.Corpo = b
	}
	r.Bruto = bruto.Bytes()
	r.Dur = time.Since(t0)
	return r, nil
}

func lerLinha(br *bufio.Reader, bruto *bytes.Buffer) (string, error) {
	l, err := br.ReadString('\n')
	bruto.WriteString(l)
	if err != nil {
		return l, err
	}
	if len(l) > 16*1024 {
		return l, errors.New("linha de cabeçalho absurdamente longa")
	}
	return l, nil
}

func lerN(br *bufio.Reader, bruto *bytes.Buffer, r *resposta, n, maxCorpo int) error {
	restante := n
	buf := make([]byte, 32*1024)
	for restante > 0 {
		k := min(restante, len(buf))
		m, err := io.ReadFull(br, buf[:k])
		if m > 0 {
			bruto.Write(buf[:m])
			if len(r.Corpo) < maxCorpo {
				r.Corpo = append(r.Corpo, buf[:min(m, maxCorpo-len(r.Corpo))]...)
			}
			restante -= m
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func lerChunked(br *bufio.Reader, bruto *bytes.Buffer, r *resposta, maxCorpo int) error {
	for {
		l, err := lerLinha(br, bruto)
		if err != nil {
			return err
		}
		s := strings.TrimRight(l, "\r\n")
		if i := strings.IndexByte(s, ';'); i >= 0 {
			s = s[:i]
		}
		n, err := strconv.ParseInt(strings.TrimSpace(s), 16, 64)
		if err != nil {
			return fmt.Errorf("tamanho de chunk inválido: %q", trunc(s, 40))
		}
		if n == 0 {
			for {
				t, err := lerLinha(br, bruto)
				if err != nil {
					return err
				}
				if strings.TrimRight(t, "\r\n") == "" {
					return nil
				}
			}
		}
		if err := lerN(br, bruto, r, int(n), maxCorpo); err != nil {
			return err
		}
		if _, err := lerLinha(br, bruto); err != nil {
			return err
		}
	}
}

func (cx *conexao) sobrou(espera time.Duration) bool {
	cx.c.SetReadDeadline(time.Now().Add(espera))
	_, err := cx.br.Peek(1)
	return err == nil
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
