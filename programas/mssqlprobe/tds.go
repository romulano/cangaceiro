package main

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	pktLogin7   = 0x10
	pktPrelogin = 0x12
)

const (
	encOff    = 0x00
	encOn     = 0x01
	encNotSup = 0x02
	encReq    = 0x03
)

type cabecalho struct {
	Tipo   byte
	Status byte
	Tam    uint16
	SPID   uint16
	ID     byte
	Janela byte
}

func montarPacote(tipo byte, corpo []byte) []byte {
	out := make([]byte, 8+len(corpo))
	out[0] = tipo
	out[1] = 0x01
	binary.BigEndian.PutUint16(out[2:], uint16(8+len(corpo)))
	out[6] = 1
	copy(out[8:], corpo)
	return out
}

func lerPacote(c net.Conn, prazo time.Duration) (cabecalho, []byte, error) {
	var h cabecalho
	_ = c.SetReadDeadline(time.Now().Add(prazo))
	cab := make([]byte, 8)
	if _, err := io.ReadFull(c, cab); err != nil {
		return h, nil, err
	}
	h = cabecalho{Tipo: cab[0], Status: cab[1], Tam: binary.BigEndian.Uint16(cab[2:]),
		SPID: binary.BigEndian.Uint16(cab[4:]), ID: cab[6], Janela: cab[7]}
	if h.Tam < 8 || h.Tam > 32768 {
		return h, nil, fmt.Errorf("tamanho de pacote TDS implausível (%d): o serviço não parece falar TDS", h.Tam)
	}
	corpo := make([]byte, int(h.Tam)-8)
	if _, err := io.ReadFull(c, corpo); err != nil {
		return h, nil, err
	}
	return h, corpo, nil
}

type Servidor struct {
	Versao     string
	Major      int
	Cripto     byte
	CriptoNome string
	Instancia  string
}

func nomeDaCripto(b byte) string {
	switch b {
	case encOff:
		return "opcional (só o login é cifrado)"
	case encOn:
		return "ligada para toda a sessão"
	case encNotSup:
		return "não suportada pelo servidor"
	case encReq:
		return "exigida pelo servidor"
	}
	return fmt.Sprintf("desconhecida (0x%02x)", b)
}

func prelogin(c net.Conn, prazo time.Duration) (Servidor, error) {
	var s Servidor
	dados := []struct {
		tok  byte
		corp []byte
	}{
		{0x00, []byte{0, 0, 0, 0, 0, 0}},
		{0x01, []byte{encOn}},
		{0x02, []byte{0x00}},
		{0x03, []byte{0, 0, 0, 0}},
	}
	cab := []byte{}
	off := 5*len(dados) + 1
	corpo := []byte{}
	for _, d := range dados {
		cab = append(cab, d.tok)
		cab = binary.BigEndian.AppendUint16(cab, uint16(off+len(corpo)))
		cab = binary.BigEndian.AppendUint16(cab, uint16(len(d.corp)))
		corpo = append(corpo, d.corp...)
	}
	cab = append(cab, 0xFF)

	_ = c.SetWriteDeadline(time.Now().Add(prazo))
	if _, err := c.Write(montarPacote(pktPrelogin, append(cab, corpo...))); err != nil {
		return s, err
	}
	_, resp, err := lerPacote(c, prazo)
	if err != nil {
		return s, err
	}
	s.Cripto = encNotSup
	for i := 0; i+4 < len(resp); i += 5 {
		tok := resp[i]
		if tok == 0xFF {
			break
		}
		o := int(binary.BigEndian.Uint16(resp[i+1:]))
		l := int(binary.BigEndian.Uint16(resp[i+3:]))
		if o < 0 || l < 0 || o+l > len(resp) {
			continue
		}
		v := resp[o : o+l]
		switch tok {
		case 0x00:
			if len(v) >= 6 {
				s.Major = int(v[0])
				s.Versao = fmt.Sprintf("%d.%d.%d.%d", v[0], v[1],
					binary.BigEndian.Uint16(v[2:]), binary.BigEndian.Uint16(v[4:]))
			}
		case 0x01:
			if len(v) >= 1 {
				s.Cripto = v[0]
			}
		case 0x02:
			s.Instancia = strings.TrimRight(string(v), "\x00")
		}
	}
	s.CriptoNome = nomeDaCripto(s.Cripto)
	return s, nil
}

type conexaoTDS struct {
	net.Conn
	handshake bool
	buf       []byte
	prazo     time.Duration
}

func (t *conexaoTDS) Write(p []byte) (int, error) {
	if !t.handshake {
		return t.Conn.Write(p)
	}
	_ = t.Conn.SetWriteDeadline(time.Now().Add(t.prazo))
	if _, err := t.Conn.Write(montarPacote(pktPrelogin, p)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (t *conexaoTDS) Read(p []byte) (int, error) {
	if !t.handshake {
		return t.Conn.Read(p)
	}
	for len(t.buf) == 0 {
		_, corpo, err := lerPacote(t.Conn, t.prazo)
		if err != nil {
			return 0, err
		}
		t.buf = corpo
	}
	n := copy(p, t.buf)
	t.buf = t.buf[n:]
	return n, nil
}

func ofuscar(senha string) []byte {
	u := utf16.Encode([]rune(senha))
	out := make([]byte, 0, len(u)*2)
	for _, r := range u {
		for _, b := range []byte{byte(r & 0xFF), byte(r >> 8)} {
			out = append(out, (b<<4|b>>4)^0xA5)
		}
	}
	return out
}

func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, 0, len(u)*2)
	for _, r := range u {
		out = binary.LittleEndian.AppendUint16(out, r)
	}
	return out
}

func montarLogin7(usuario, senha, banco, host, app string) []byte {
	const fixo = 94
	hostB, userB := utf16le(host), utf16le(usuario)
	senhaB := ofuscar(senha)
	appB, servB := utf16le(app), utf16le("")
	cltB, langB := utf16le(app), utf16le("")
	bancoB := utf16le(banco)

	blob := []byte{}
	add := func(b []byte) (uint16, uint16) {
		off := uint16(fixo + len(blob))
		blob = append(blob, b...)
		return off, uint16(len(b) / 2)
	}
	hOff, hLen := add(hostB)
	uOff, uLen := add(userB)
	pOff, pLen := add(senhaB)
	aOff, aLen := add(appB)
	sOff, sLen := add(servB)
	cOff, cLen := add(cltB)
	lOff, lLen := add(langB)
	dOff, dLen := add(bancoB)

	p := make([]byte, 0, fixo+len(blob))
	p = binary.LittleEndian.AppendUint32(p, uint32(fixo+len(blob)))
	p = binary.LittleEndian.AppendUint32(p, 0x74000004)
	p = binary.LittleEndian.AppendUint32(p, 4096)
	p = binary.LittleEndian.AppendUint32(p, 7)
	p = binary.LittleEndian.AppendUint32(p, 0)
	p = binary.LittleEndian.AppendUint32(p, 0)
	p = append(p, 0xE0, 0x03, 0x00, 0x00)
	p = binary.LittleEndian.AppendUint32(p, 0)
	p = binary.LittleEndian.AppendUint32(p, 0)

	par := func(o, l uint16) {
		p = binary.LittleEndian.AppendUint16(p, o)
		p = binary.LittleEndian.AppendUint16(p, l)
	}
	par(hOff, hLen)
	par(uOff, uLen)
	par(pOff, pLen)
	par(aOff, aLen)
	par(sOff, sLen)
	par(0, 0)
	par(cOff, cLen)
	par(lOff, lLen)
	par(dOff, dLen)
	p = append(p, make([]byte, 6)...)
	par(0, 0)
	par(0, 0)
	par(0, 0)
	p = binary.LittleEndian.AppendUint32(p, 0)
	return append(p, blob...)
}

type Veredito struct {
	Aceita   bool
	Numero   int
	Estado   int
	Mensagem string
}

func lerResposta(corpo []byte) Veredito {
	v := Veredito{}
	i := 0
	for i < len(corpo) {
		switch tok := corpo[i]; tok {
		case 0xAD:
			v.Aceita = true
			return v
		case 0xAA, 0xAB:
			if i+3 > len(corpo) {
				return v
			}
			tam := int(binary.LittleEndian.Uint16(corpo[i+1:]))
			fim := i + 3 + tam
			if fim > len(corpo) {
				return v
			}
			d := corpo[i+3 : fim]
			if len(d) >= 6 && tok == 0xAA {
				v.Numero = int(binary.LittleEndian.Uint32(d))
				v.Estado = int(d[4])
				if len(d) >= 8 {
					n := int(binary.LittleEndian.Uint16(d[6:]))
					if 8+n*2 <= len(d) {
						u := make([]uint16, n)
						for k := 0; k < n; k++ {
							u[k] = binary.LittleEndian.Uint16(d[8+k*2:])
						}
						v.Mensagem = string(utf16.Decode(u))
					}
				}
			}
			i = fim
			continue
		case 0xFD, 0xFE, 0xFF:
			return v
		case 0xE3:
			if i+3 > len(corpo) {
				return v
			}
			i += 3 + int(binary.LittleEndian.Uint16(corpo[i+1:]))
			continue
		}
		i++
	}
	return v
}

func motivoDoEstado(estado int) string {
	switch estado {
	case 1:
		return "login recusado (o servidor não diz o motivo ao cliente — o estado " +
			"detalhado só vai para o log dele)"
	case 2, 5:
		return "o usuário não existe"
	case 6:
		return "tentou login do Windows como login do SQL"
	case 7:
		return "a conta existe mas está desabilitada (e a senha está errada)"
	case 8, 56:
		return "a conta EXISTE — a senha é que está errada"
	case 9:
		return "senha inválida"
	case 11, 12:
		return "login válido, mas sem permissão de acesso ao servidor"
	case 18:
		return "a senha precisa ser trocada"
	case 38:
		return "o banco pedido não foi encontrado"
	case 46:
		return "o banco pedido não existe para este login"
	}
	return ""
}

func Testar(alvo, usuario, senha, banco string, prazo time.Duration) (Servidor, Veredito, error) {
	var s Servidor
	var v Veredito
	c, err := net.DialTimeout("tcp", alvo, prazo)
	if err != nil {
		return s, v, err
	}
	defer c.Close()

	s, err = prelogin(c, prazo)
	if err != nil {
		return s, v, fmt.Errorf("PRELOGIN: %w", err)
	}
	if usuario == "" {
		return s, v, nil
	}
	if s.Cripto == encNotSup {
		return s, v, errors.New("o servidor recusa TLS (ENCRYPT_NOT_SUP) e o TDS não manda login em claro")
	}

	env := &conexaoTDS{Conn: c, handshake: true, prazo: prazo}
	tc := tls.Client(env, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10})
	if err := tc.Handshake(); err != nil {
		return s, v, fmt.Errorf("handshake TLS dentro do TDS: %w", err)
	}
	env.handshake = false

	_ = tc.SetWriteDeadline(time.Now().Add(prazo))
	if _, err := tc.Write(montarPacote(pktLogin7,
		montarLogin7(usuario, senha, banco, "probe", "mssqlprobe"))); err != nil {
		return s, v, fmt.Errorf("enviando LOGIN7: %w", err)
	}
	_, corpo, err := lerPacote(tc, prazo)
	if err != nil {
		return s, v, fmt.Errorf("lendo a resposta do login: %w", err)
	}
	return s, lerResposta(corpo), nil
}
