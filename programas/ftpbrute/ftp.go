package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

type ftpConn struct {
	c  net.Conn
	br *bufio.Reader
	to time.Duration
}

func discarFTP(ctx context.Context, addr string, timeout time.Duration) (*ftpConn, error) {
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return &ftpConn{c: c, br: bufio.NewReader(c), to: timeout}, nil
}

func (f *ftpConn) Close() {
	if f.c != nil {
		f.c.Close()
	}
}

func (f *ftpConn) ler() (int, string, error) {
	f.c.SetDeadline(time.Now().Add(f.to))
	linha, err := f.br.ReadString('\n')
	if err != nil {
		return 0, "", err
	}
	linha = strings.TrimRight(linha, "\r\n")
	if len(linha) < 4 {
		return 0, linha, fmt.Errorf("resposta FTP curta: %q", linha)
	}
	codigo, err := strconv.Atoi(strings.TrimSpace(linha[:3]))
	if err != nil {
		return 0, linha, fmt.Errorf("resposta FTP sem código: %q", linha)
	}
	texto := linha
	if linha[3] == '-' {
		fim := strconv.Itoa(codigo) + " "
		for {
			f.c.SetDeadline(time.Now().Add(f.to))
			l, err := f.br.ReadString('\n')
			if err != nil {
				return codigo, texto, err
			}
			l = strings.TrimRight(l, "\r\n")
			texto += "\n" + l
			if strings.HasPrefix(l, fim) {
				break
			}
		}
	}
	return codigo, texto, nil
}

func (f *ftpConn) cmd(formato string, a ...any) (int, string, error) {
	f.c.SetDeadline(time.Now().Add(f.to))
	if _, err := fmt.Fprintf(f.c, formato+"\r\n", a...); err != nil {
		return 0, "", err
	}
	return f.ler()
}

func primeiraLinha(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

type ftpProto struct {
	addr    string
	timeout time.Duration
	tlsAuth bool

	Banner   string
	ExigeTLS bool
}

func (p *ftpProto) Preparar(ctx context.Context) (string, error) {
	c, err := discarFTP(ctx, p.addr, p.timeout)
	if err != nil {
		return "", err
	}
	defer c.Close()
	code, banner, err := c.ler()
	if err != nil {
		return "", err
	}
	if code != 220 {
		return "", fmt.Errorf("o serviço não respondeu 220 no banner: %s", primeiraLinha(banner))
	}
	p.Banner = primeiraLinha(banner)

	if _, feat, err := c.cmd("FEAT"); err == nil && strings.Contains(strings.ToUpper(feat), "AUTH TLS") && !p.tlsAuth {
		if code, resp, err := c.cmd("USER %s", "ftpbrute-probe"); err == nil {
			if code == 530 && contémQualquer(strings.ToLower(resp), "encryption", "tls", "ssl", "secure") {
				p.ExigeTLS = true
			}
		}
	}
	return p.Banner, nil
}

func contémQualquer(s string, alvos ...string) bool {
	for _, a := range alvos {
		if strings.Contains(s, a) {
			return true
		}
	}
	return false
}

func (p *ftpProto) Tentar(ctx context.Context, usuario, senha string) (veredito, string, error) {
	c, err := discarFTP(ctx, p.addr, p.timeout)
	if err != nil {
		return vIndefinido, "", err
	}
	defer c.Close()

	code, resp, err := c.ler()
	if err != nil {
		return vIndefinido, "", err
	}
	if code == 421 {
		return vBloqueado, primeiraLinha(resp), nil
	}
	if code != 220 {
		return vIndefinido, primeiraLinha(resp), fmt.Errorf("banner inesperado: %d", code)
	}
	if p.tlsAuth {
		if code, resp, err := c.cmd("AUTH TLS"); err != nil || code != 234 {
			return vIndefinido, primeiraLinha(resp), fmt.Errorf("AUTH TLS recusado: %v", err)
		}
		tc := tls.Client(c.c, &tls.Config{InsecureSkipVerify: true})
		if err := tc.HandshakeContext(ctx); err != nil {
			return vIndefinido, "", err
		}
		c.c = tc
		c.br = bufio.NewReader(tc)
	}

	code, resp, err = c.cmd("USER %s", usuario)
	if err != nil {
		return vIndefinido, "", err
	}
	switch code {
	case 230:
		return vAceito, primeiraLinha(resp), nil
	case 331, 332:
	case 421:
		return vBloqueado, primeiraLinha(resp), nil
	case 530:
		return vRecusado, primeiraLinha(resp), nil
	default:
		return vIndefinido, primeiraLinha(resp), fmt.Errorf("resposta inesperada ao USER: %d", code)
	}

	code, resp, err = c.cmd("PASS %s", senha)
	if err != nil {
		return vIndefinido, "", err
	}
	switch code {
	case 230:
		return vAceito, primeiraLinha(resp), nil
	case 530, 532:
		return vRecusado, primeiraLinha(resp), nil
	case 421:
		return vBloqueado, primeiraLinha(resp), nil
	default:
		return vIndefinido, primeiraLinha(resp), fmt.Errorf("resposta inesperada ao PASS: %d", code)
	}
}

func (p *ftpProto) listar(ctx context.Context, usuario, senha string, maxLinhas int) (string, error) {
	c, err := discarFTP(ctx, p.addr, p.timeout)
	if err != nil {
		return "", err
	}
	defer c.Close()
	if _, _, err := c.ler(); err != nil {
		return "", err
	}
	if p.tlsAuth {
		if code, _, err := c.cmd("AUTH TLS"); err != nil || code != 234 {
			return "", fmt.Errorf("AUTH TLS recusado")
		}
		tc := tls.Client(c.c, &tls.Config{InsecureSkipVerify: true})
		if err := tc.HandshakeContext(ctx); err != nil {
			return "", err
		}
		c.c = tc
		c.br = bufio.NewReader(tc)
	}
	if code, _, err := c.cmd("USER %s", usuario); err != nil {
		return "", err
	} else if code == 331 || code == 332 {
		if code, resp, err := c.cmd("PASS %s", senha); err != nil {
			return "", err
		} else if code != 230 {
			return "", fmt.Errorf("login não repetiu: %s", primeiraLinha(resp))
		}
	}
	var sb strings.Builder
	if _, r, err := c.cmd("SYST"); err == nil {
		sb.WriteString(primeiraLinha(r) + "\n")
	}
	if _, r, err := c.cmd("PWD"); err == nil {
		sb.WriteString(primeiraLinha(r) + "\n")
	}

	code, resp, err := c.cmd("PASV")
	if err != nil || code != 227 {
		return sb.String(), nil
	}
	dataAddr, err := endereçoPASV(p.addr, resp)
	if err != nil {
		return sb.String(), nil
	}
	d := net.Dialer{Timeout: p.timeout}
	dc, err := d.DialContext(ctx, "tcp", dataAddr)
	if err != nil {
		return sb.String(), nil
	}
	defer dc.Close()
	if code, _, err := c.cmd("LIST"); err != nil || (code != 150 && code != 125) {
		return sb.String(), nil
	}
	dc.SetDeadline(time.Now().Add(p.timeout))
	br := bufio.NewReader(dc)
	for i := 0; i < maxLinhas; i++ {
		l, err := br.ReadString('\n')
		if l != "" {
			sb.WriteString(strings.TrimRight(l, "\r\n") + "\n")
		}
		if err != nil {
			break
		}
	}
	c.ler()
	return sb.String(), nil
}

func endereçoPASV(controle, resp string) (string, error) {
	i := strings.IndexByte(resp, '(')
	j := strings.IndexByte(resp, ')')
	if i < 0 || j < i {
		return "", fmt.Errorf("227 sem parênteses")
	}
	partes := strings.Split(resp[i+1:j], ",")
	if len(partes) != 6 {
		return "", fmt.Errorf("227 com %d campos", len(partes))
	}
	p1, err1 := strconv.Atoi(strings.TrimSpace(partes[4]))
	p2, err2 := strconv.Atoi(strings.TrimSpace(partes[5]))
	if err1 != nil || err2 != nil {
		return "", fmt.Errorf("227 com porta inválida")
	}
	host, _, err := net.SplitHostPort(controle)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(p1*256+p2)), nil
}
