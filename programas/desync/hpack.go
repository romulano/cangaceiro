package main

import (
	"errors"
	"fmt"
)

type campo struct{ Nome, Valor string }

func hpackInteiro(dst []byte, v int, prefixo uint8, primeiro byte) []byte {
	max := int(1<<prefixo) - 1
	if v < max {
		return append(dst, primeiro|byte(v))
	}
	dst = append(dst, primeiro|byte(max))
	v -= max
	for v >= 128 {
		dst = append(dst, byte(v%128+128))
		v /= 128
	}
	return append(dst, byte(v))
}

func hpackString(dst []byte, s string) []byte {
	dst = hpackInteiro(dst, len(s), 7, 0)
	return append(dst, s...)
}

func hpackCampo(dst []byte, c campo) []byte {
	dst = append(dst, 0x00)
	dst = hpackString(dst, c.Nome)
	return hpackString(dst, c.Valor)
}

func hpackBloco(cs []campo) []byte {
	var b []byte
	for _, c := range cs {
		b = hpackCampo(b, c)
	}
	return b
}

var tabelaEstatica = []campo{
	{":authority", ""}, {":method", "GET"}, {":method", "POST"}, {":path", "/"},
	{":path", "/index.html"}, {":scheme", "http"}, {":scheme", "https"},
	{":status", "200"}, {":status", "204"}, {":status", "206"}, {":status", "304"},
	{":status", "400"}, {":status", "404"}, {":status", "500"},
	{"accept-charset", ""}, {"accept-encoding", "gzip, deflate"},
	{"accept-language", ""}, {"accept-ranges", ""}, {"accept", ""},
	{"access-control-allow-origin", ""}, {"age", ""}, {"allow", ""},
	{"authorization", ""}, {"cache-control", ""}, {"content-disposition", ""},
	{"content-encoding", ""}, {"content-language", ""}, {"content-length", ""},
	{"content-location", ""}, {"content-range", ""}, {"content-type", ""},
	{"cookie", ""}, {"date", ""}, {"etag", ""}, {"expect", ""}, {"expires", ""},
	{"from", ""}, {"host", ""}, {"if-match", ""}, {"if-modified-since", ""},
	{"if-none-match", ""}, {"if-range", ""}, {"if-unmodified-since", ""},
	{"last-modified", ""}, {"link", ""}, {"location", ""}, {"max-forwards", ""},
	{"proxy-authenticate", ""}, {"proxy-authorization", ""}, {"range", ""},
	{"referer", ""}, {"refresh", ""}, {"retry-after", ""}, {"server", ""},
	{"set-cookie", ""}, {"strict-transport-security", ""}, {"transfer-encoding", ""},
	{"user-agent", ""}, {"vary", ""}, {"via", ""}, {"www-authenticate", ""},
}

type decodHPACK struct {
	din  []campo
	tam  int
	teto int
}

func novoDecod(teto int) *decodHPACK { return &decodHPACK{teto: teto} }

func (d *decodHPACK) inserir(c campo) {
	d.din = append([]campo{c}, d.din...)
	d.tam += len(c.Nome) + len(c.Valor) + 32
	d.evict()
}

func (d *decodHPACK) evict() {
	for d.tam > d.teto && len(d.din) > 0 {
		u := d.din[len(d.din)-1]
		d.tam -= len(u.Nome) + len(u.Valor) + 32
		d.din = d.din[:len(d.din)-1]
	}
}

func (d *decodHPACK) buscar(i int) (campo, error) {
	if i <= 0 {
		return campo{}, errors.New("índice HPACK 0 é inválido")
	}
	if i <= len(tabelaEstatica) {
		return tabelaEstatica[i-1], nil
	}
	j := i - len(tabelaEstatica) - 1
	if j >= len(d.din) {
		return campo{}, fmt.Errorf("índice HPACK %d fora da tabela", i)
	}
	return d.din[j], nil
}

func lerInteiro(b []byte, i int, prefixo uint8) (int, int, error) {
	if i >= len(b) {
		return 0, i, errors.New("bloco HPACK truncado")
	}
	max := int(1<<prefixo) - 1
	v := int(b[i]) & max
	i++
	if v < max {
		return v, i, nil
	}
	m := 0
	for {
		if i >= len(b) {
			return 0, i, errors.New("inteiro HPACK truncado")
		}
		x := b[i]
		i++
		v += int(x&127) << uint(m)
		m += 7
		if x&128 == 0 {
			return v, i, nil
		}
		if m > 28 {
			return 0, i, errors.New("inteiro HPACK absurdo")
		}
	}
}

func lerString(b []byte, i int) (string, int, error) {
	if i >= len(b) {
		return "", i, errors.New("string HPACK truncada")
	}
	huff := b[i]&0x80 != 0
	n, i, err := lerInteiro(b, i, 7)
	if err != nil {
		return "", i, err
	}
	if i+n > len(b) {
		return "", i, errors.New("string HPACK maior que o bloco")
	}
	raw := b[i : i+n]
	i += n
	if !huff {
		return string(raw), i, nil
	}
	dec, err := huffDecode(raw)
	if err != nil {
		return "", i, err
	}
	return string(dec), i, nil
}

func (d *decodHPACK) decodificar(b []byte) ([]campo, error) {
	var out []campo
	for i := 0; i < len(b); {
		x := b[i]
		switch {
		case x&0x80 != 0:
			idx, j, err := lerInteiro(b, i, 7)
			if err != nil {
				return out, err
			}
			c, err := d.buscar(idx)
			if err != nil {
				return out, err
			}
			out = append(out, c)
			i = j
		case x&0xC0 == 0x40:
			c, j, err := d.literal(b, i, 6)
			if err != nil {
				return out, err
			}
			d.inserir(c)
			out = append(out, c)
			i = j
		case x&0xE0 == 0x20:
			n, j, err := lerInteiro(b, i, 5)
			if err != nil {
				return out, err
			}
			d.teto = n
			d.evict()
			i = j
		default:
			c, j, err := d.literal(b, i, 4)
			if err != nil {
				return out, err
			}
			out = append(out, c)
			i = j
		}
	}
	return out, nil
}

func (d *decodHPACK) literal(b []byte, i int, prefixo uint8) (campo, int, error) {
	idx, j, err := lerInteiro(b, i, prefixo)
	if err != nil {
		return campo{}, j, err
	}
	var c campo
	if idx == 0 {
		c.Nome, j, err = lerString(b, j)
		if err != nil {
			return c, j, err
		}
	} else {
		base, err := d.buscar(idx)
		if err != nil {
			return c, j, err
		}
		c.Nome = base.Nome
	}
	c.Valor, j, err = lerString(b, j)
	return c, j, err
}
