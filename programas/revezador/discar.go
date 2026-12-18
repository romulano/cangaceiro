package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func Discar(ctx context.Context, u *Upstream, destino string, timeout time.Duration) (net.Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "tcp", u.URL.Host)
	if err != nil {
		return nil, fmt.Errorf("conectar no proxy %s: %w", u.Nome, err)
	}
	if u.Esquema() == "https" {
		host, _, _ := net.SplitHostPort(u.URL.Host)
		tc := tls.Client(c, &tls.Config{ServerName: host})
		if err := tc.HandshakeContext(ctx); err != nil {
			c.Close()
			return nil, fmt.Errorf("TLS com o proxy %s: %w", u.Nome, err)
		}
		c = tc
	}
	if prazo, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(prazo)
	} else if timeout > 0 {
		_ = c.SetDeadline(time.Now().Add(timeout))
	}

	if u.EhSocks() {
		err = apertoSocks5(c, u, destino)
	} else {
		err = apertoConnect(c, u, destino)
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

func apertoConnect(c net.Conn, u *Upstream, destino string) error {
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: destino},
		Host:   destino,
		Header: http.Header{},
	}
	if cab := autorizacao(u); cab != "" {
		req.Header.Set("Proxy-Authorization", cab)
	}
	if err := req.Write(c); err != nil {
		return fmt.Errorf("CONNECT em %s: %w", u.Nome, err)
	}
	br := bufio.NewReader(c)
	res, err := http.ReadResponse(br, req)
	if err != nil {
		return fmt.Errorf("resposta do CONNECT em %s: %w", u.Nome, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s recusou o CONNECT: %s", u.Nome, res.Status)
	}
	if br.Buffered() > 0 {
		return fmt.Errorf("%s mandou dados antes do túnel abrir", u.Nome)
	}
	return nil
}

func autorizacao(u *Upstream) string {
	if u.URL.User == nil {
		return ""
	}
	senha, _ := u.URL.User.Password()
	return "Basic " + base64Padrao(u.URL.User.Username()+":"+senha)
}

func apertoSocks5(c net.Conn, u *Upstream, destino string) error {
	metodos := []byte{0x00}
	if u.URL.User != nil {
		metodos = []byte{0x02, 0x00}
	}
	saudacao := append([]byte{0x05, byte(len(metodos))}, metodos...)
	if _, err := c.Write(saudacao); err != nil {
		return fmt.Errorf("saudação SOCKS5 em %s: %w", u.Nome, err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil {
		return fmt.Errorf("resposta SOCKS5 de %s: %w", u.Nome, err)
	}
	if resp[0] != 0x05 {
		return fmt.Errorf("%s não fala SOCKS5 (versão %d)", u.Nome, resp[0])
	}
	switch resp[1] {
	case 0x00:
	case 0x02:
		if err := autSocks5(c, u); err != nil {
			return err
		}
	case 0xFF:
		return fmt.Errorf("%s recusou todos os métodos de autenticação", u.Nome)
	default:
		return fmt.Errorf("%s pediu método %d, que não implementamos", u.Nome, resp[1])
	}

	host, porta, err := net.SplitHostPort(destino)
	if err != nil {
		return fmt.Errorf("destino %q: %w", destino, err)
	}
	p, err := strconv.Atoi(porta)
	if err != nil || p <= 0 || p > 65535 {
		return fmt.Errorf("porta %q inválida", porta)
	}
	pedido := []byte{0x05, 0x01, 0x00}
	pedido = append(pedido, enderecoSocks(host)...)
	pedido = binary.BigEndian.AppendUint16(pedido, uint16(p))
	if _, err := c.Write(pedido); err != nil {
		return fmt.Errorf("CONNECT SOCKS5 em %s: %w", u.Nome, err)
	}
	cab := make([]byte, 4)
	if _, err := io.ReadFull(c, cab); err != nil {
		return fmt.Errorf("resposta do CONNECT SOCKS5 de %s: %w", u.Nome, err)
	}
	if cab[1] != 0x00 {
		return fmt.Errorf("%s recusou o destino: %s", u.Nome, motivoSocks(cab[1]))
	}
	if _, err := lerEnderecoSocks(c, cab[3]); err != nil {
		return err
	}
	porta2 := make([]byte, 2)
	_, err = io.ReadFull(c, porta2)
	return err
}

func autSocks5(c net.Conn, u *Upstream) error {
	senha, _ := u.URL.User.Password()
	usuario := u.URL.User.Username()
	if len(usuario) > 255 || len(senha) > 255 {
		return fmt.Errorf("usuário ou senha do proxy %s passa de 255 bytes", u.Nome)
	}
	msg := []byte{0x01, byte(len(usuario))}
	msg = append(msg, usuario...)
	msg = append(msg, byte(len(senha)))
	msg = append(msg, senha...)
	if _, err := c.Write(msg); err != nil {
		return fmt.Errorf("autenticação SOCKS5 em %s: %w", u.Nome, err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil {
		return fmt.Errorf("resposta da autenticação de %s: %w", u.Nome, err)
	}
	if resp[1] != 0x00 {
		return fmt.Errorf("%s recusou usuário/senha", u.Nome)
	}
	return nil
}

func enderecoSocks(host string) []byte {
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return append([]byte{0x01}, v4...)
		}
		return append([]byte{0x04}, ip.To16()...)
	}
	if len(host) > 255 {
		host = host[:255]
	}
	return append([]byte{0x03, byte(len(host))}, host...)
}

func lerEnderecoSocks(c net.Conn, tipo byte) ([]byte, error) {
	var n int
	switch tipo {
	case 0x01:
		n = 4
	case 0x04:
		n = 16
	case 0x03:
		t := make([]byte, 1)
		if _, err := io.ReadFull(c, t); err != nil {
			return nil, err
		}
		n = int(t[0])
	default:
		return nil, fmt.Errorf("tipo de endereço SOCKS5 desconhecido: %d", tipo)
	}
	b := make([]byte, n)
	_, err := io.ReadFull(c, b)
	return b, err
}

func motivoSocks(c byte) string {
	switch c {
	case 0x01:
		return "falha geral no servidor"
	case 0x02:
		return "conexão não permitida pela regra do proxy"
	case 0x03:
		return "rede inalcançável"
	case 0x04:
		return "host inalcançável"
	case 0x05:
		return "conexão recusada pelo destino"
	case 0x06:
		return "TTL expirado"
	case 0x07:
		return "comando não suportado"
	case 0x08:
		return "tipo de endereço não suportado"
	}
	return "código " + strconv.Itoa(int(c))
}

func base64Padrao(s string) string {
	const abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var b strings.Builder
	for i := 0; i < len(s); i += 3 {
		var bloco [3]byte
		n := copy(bloco[:], s[i:])
		v := uint32(bloco[0])<<16 | uint32(bloco[1])<<8 | uint32(bloco[2])
		b.WriteByte(abc[v>>18&63])
		b.WriteByte(abc[v>>12&63])
		if n > 1 {
			b.WriteByte(abc[v>>6&63])
		} else {
			b.WriteByte('=')
		}
		if n > 2 {
			b.WriteByte(abc[v&63])
		} else {
			b.WriteByte('=')
		}
	}
	return b.String()
}
