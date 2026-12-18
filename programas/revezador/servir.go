package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

type Servidor struct {
	pool       *Pool
	timeout    time.Duration
	porRequest bool
	log        *Registro
}

func (s *Servidor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.tunelar(w, r)
		return
	}
	if !r.URL.IsAbs() {
		http.Error(w, "isto é um proxy: mande a URI absoluta, ou use CONNECT", http.StatusBadRequest)
		return
	}
	s.encaminhar(w, r)
}

func (s *Servidor) encaminhar(w http.ResponseWriter, r *http.Request) {
	u, pos := s.pool.Proximo()
	if u == nil {
		http.Error(w, "nenhum proxy na lista", http.StatusServiceUnavailable)
		return
	}
	inicio := time.Now()

	tr := &http.Transport{DisableKeepAlives: true}
	if u.EhSocks() {
		tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
			return Discar(ctx, u, addr, s.timeout)
		}
	} else {
		tr.Proxy = func(*http.Request) (*url.URL, error) { return u.URL, nil }
	}

	fora := r.Clone(r.Context())
	fora.RequestURI = ""
	limparCabecalhosDeSalto(fora.Header)
	fora.Close = true

	cli := &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer tr.CloseIdleConnections()
	res, err := cli.Do(fora)
	if err != nil {
		u.falhas.Add(1)
		s.log.Falha("http", r.URL.String(), u, pos, err)
		http.Error(w, "proxy "+u.Nome+": "+err.Error(), http.StatusBadGateway)
		return
	}
	defer res.Body.Close()
	u.usos.Add(1)
	s.log.Saida("http", r.Method+" "+r.URL.String(), u, pos, s.pool.Tamanho(), time.Since(inicio))

	limparCabecalhosDeSalto(res.Header)
	for k, vs := range res.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	if s.porRequest {
		w.Header().Set("Connection", "close")
	}
	w.WriteHeader(res.StatusCode)
	_, _ = io.Copy(w, res.Body)
}

func (s *Servidor) tunelar(w http.ResponseWriter, r *http.Request) {
	u, pos := s.pool.Proximo()
	if u == nil {
		http.Error(w, "nenhum proxy na lista", http.StatusServiceUnavailable)
		return
	}
	destino := comPorta(r.Host, "443")
	inicio := time.Now()
	cima, err := Discar(r.Context(), u, destino, s.timeout)
	if err != nil {
		u.falhas.Add(1)
		s.log.Falha("connect", destino, u, pos, err)
		http.Error(w, "proxy "+u.Nome+": "+err.Error(), http.StatusBadGateway)
		return
	}
	u.usos.Add(1)

	sequestrador, ok := w.(http.Hijacker)
	if !ok {
		cima.Close()
		http.Error(w, "servidor não suporta túnel", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
	baixo, buf, err := sequestrador.Hijack()
	if err != nil {
		cima.Close()
		return
	}
	if n := buf.Reader.Buffered(); n > 0 {
		if b, e := buf.Reader.Peek(n); e == nil {
			_, _ = cima.Write(b)
		}
	}
	s.log.Saida("connect", destino, u, pos, s.pool.Tamanho(), time.Since(inicio))
	emparelhar(baixo, cima)
}

func (s *Servidor) ServirSocks(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.atenderSocks(c)
	}
}

func (s *Servidor) atenderSocks(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(s.timeout))
	br := bufio.NewReader(c)

	cab := make([]byte, 2)
	if _, err := io.ReadFull(br, cab); err != nil || cab[0] != 0x05 {
		return
	}
	if _, err := io.CopyN(io.Discard, br, int64(cab[1])); err != nil {
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	ped := make([]byte, 4)
	if _, err := io.ReadFull(br, ped); err != nil || ped[0] != 0x05 {
		return
	}
	if ped[1] != 0x01 {
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	host, err := lerHostSocks(br, ped[3])
	if err != nil {
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return
	}
	destino := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(pb))))

	u, pos := s.pool.Proximo()
	if u == nil {
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	inicio := time.Now()
	cima, err := Discar(context.Background(), u, destino, s.timeout)
	if err != nil {
		u.falhas.Add(1)
		s.log.Falha("socks", destino, u, pos, err)
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	u.usos.Add(1)
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		cima.Close()
		return
	}
	_ = c.SetDeadline(time.Time{})
	s.log.Saida("socks", destino, u, pos, s.pool.Tamanho(), time.Since(inicio))

	if n := br.Buffered(); n > 0 {
		if b, e := br.Peek(n); e == nil {
			_, _ = cima.Write(b)
		}
	}
	emparelhar(c, cima)
}

func lerHostSocks(br *bufio.Reader, tipo byte) (string, error) {
	switch tipo {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case 0x03:
		t := make([]byte, 1)
		if _, err := io.ReadFull(br, t); err != nil {
			return "", err
		}
		b := make([]byte, t[0])
		if _, err := io.ReadFull(br, b); err != nil {
			return "", err
		}
		return string(b), nil
	}
	return "", fmt.Errorf("tipo de endereço %d", tipo)
}

func emparelhar(a, b net.Conn) {
	defer a.Close()
	defer b.Close()
	var wg sync.WaitGroup
	wg.Add(2)
	copiar := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if c, ok := dst.(*net.TCPConn); ok {
			_ = c.CloseWrite()
		}
	}
	go copiar(a, b)
	go copiar(b, a)
	wg.Wait()
}

func comPorta(host, padrao string) string {
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	return net.JoinHostPort(host, padrao)
}

func limparCabecalhosDeSalto(h http.Header) {
	for _, k := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		h.Del(k)
	}
}
