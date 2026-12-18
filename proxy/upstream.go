package proxy

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func (p *Proxy) proxyFunc(*http.Request) (*url.URL, error) {
	p.upMu.RLock()
	defer p.upMu.RUnlock()
	return p.upstream, nil
}

func (p *Proxy) SetUpstream(u *url.URL) {
	p.upMu.Lock()
	p.upstream = u
	p.upMu.Unlock()
}

func (p *Proxy) Upstream() *url.URL {
	p.upMu.RLock()
	defer p.upMu.RUnlock()
	return p.upstream
}

func HTTPVariant(u *url.URL) *url.URL {
	if u == nil {
		return nil
	}
	c := *u
	c.Scheme = "http"
	return &c
}

func Probe(u *url.URL, timeout time.Duration) error {
	if u == nil {
		return errors.New("proxy vazio")
	}
	host := u.Host
	if host == "" {
		return errors.New("proxy sem host")
	}
	if _, _, err := net.SplitHostPort(host); err != nil {
		switch strings.ToLower(u.Scheme) {
		case "socks5", "socks5h":
			host = net.JoinHostPort(host, "1080")
		default:
			host = net.JoinHostPort(host, "8080")
		}
	}
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	conn, err := net.DialTimeout("tcp", host, timeout)
	if err != nil {
		return fmt.Errorf("não conectei ao proxy %s: %w", host, err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))

	switch strings.ToLower(u.Scheme) {
	case "socks5", "socks5h":
		return socks5Handshake(conn, u)
	case "http", "https":
		return nil
	default:
		return fmt.Errorf("esquema de proxy não suportado: %s (use socks5:// ou http://)", u.Scheme)
	}
}

func socks5Handshake(conn net.Conn, u *url.URL) error {
	user, pass := "", ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	hasAuth := user != ""

	methods := []byte{0x00}
	if hasAuth {
		methods = []byte{0x02, 0x00}
	}
	greet := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greet); err != nil {
		return fmt.Errorf("socks5: falha ao saudar: %w", err)
	}
	resp := make([]byte, 2)
	if _, err := readFull(conn, resp); err != nil {
		return fmt.Errorf("socks5: sem resposta à saudação: %w", err)
	}
	if resp[0] != 0x05 {
		return fmt.Errorf("socks5: versão inesperada 0x%02x", resp[0])
	}
	switch resp[1] {
	case 0x00:
		return nil
	case 0x02:
		if !hasAuth {
			return errors.New("socks5: o proxy exige usuário:senha (nenhuma configurada)")
		}
		return socks5Auth(conn, user, pass)
	case 0xFF:
		return errors.New("socks5: o proxy não aceitou os métodos oferecidos (credenciais recusadas?)")
	default:
		return fmt.Errorf("socks5: método não suportado 0x%02x", resp[1])
	}
}

func socks5Auth(conn net.Conn, user, pass string) error {
	if len(user) > 255 || len(pass) > 255 {
		return errors.New("socks5: usuário/senha longos demais")
	}
	buf := []byte{0x01, byte(len(user))}
	buf = append(buf, user...)
	buf = append(buf, byte(len(pass)))
	buf = append(buf, pass...)
	if _, err := conn.Write(buf); err != nil {
		return fmt.Errorf("socks5: falha ao enviar credenciais: %w", err)
	}
	ar := make([]byte, 2)
	if _, err := readFull(conn, ar); err != nil {
		return fmt.Errorf("socks5: sem resposta à autenticação: %w", err)
	}
	if ar[1] != 0x00 {
		return errors.New("socks5: credenciais recusadas pelo proxy")
	}
	return nil
}

func readFull(conn net.Conn, b []byte) (int, error) {
	got := 0
	for got < len(b) {
		n, err := conn.Read(b[got:])
		got += n
		if err != nil {
			return got, err
		}
	}
	return got, nil
}
