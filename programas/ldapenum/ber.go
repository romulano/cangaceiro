package main

import (
	"errors"
	"fmt"
)

const (
	berBool  = 0x01
	berInt   = 0x02
	berOctet = 0x04
	berEnum  = 0x0a
	berSeq   = 0x30
	berSet   = 0x31
)

func berLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var tmp []byte
	for n > 0 {
		tmp = append([]byte{byte(n & 0xff)}, tmp...)
		n >>= 8
	}
	return append([]byte{0x80 | byte(len(tmp))}, tmp...)
}

func berTLV(tag byte, content []byte) []byte {
	out := []byte{tag}
	out = append(out, berLen(len(content))...)
	return append(out, content...)
}

func berInteger(v int) []byte {
	if v == 0 {
		return berTLV(berInt, []byte{0})
	}
	var b []byte
	for uv := v; uv > 0; uv >>= 8 {
		b = append([]byte{byte(uv & 0xff)}, b...)
	}
	if b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return berTLV(berInt, b)
}

func berEnumerated(v int) []byte { out := berInteger(v); out[0] = berEnum; return out }
func berString(s string) []byte  { return berTLV(berOctet, []byte(s)) }
func berBytes(b []byte) []byte   { return berTLV(berOctet, b) }
func berBoolean(v bool) []byte {
	if v {
		return berTLV(berBool, []byte{0xff})
	}
	return berTLV(berBool, []byte{0x00})
}
func berSequence(parts ...[]byte) []byte {
	var c []byte
	for _, p := range parts {
		c = append(c, p...)
	}
	return berTLV(berSeq, c)
}

func berCtx(n int, compound bool, content []byte) []byte {
	tag := byte(0x80) | byte(n)
	if compound {
		tag |= 0x20
	}
	return berTLV(tag, content)
}
func berApp(n int, compound bool, content []byte) []byte {
	tag := byte(0x40) | byte(n)
	if compound {
		tag |= 0x20
	}
	return berTLV(tag, content)
}

type berNode struct {
	tag      byte
	class    byte
	num      int
	compound bool
	content  []byte
}

func parseBER(b []byte, off int) (berNode, int, error) {
	if off >= len(b) {
		return berNode{}, 0, errors.New("BER: fim inesperado")
	}
	tag := b[off]
	n := berNode{tag: tag, class: tag >> 6, num: int(tag & 0x1f), compound: tag&0x20 != 0}
	off++
	if off >= len(b) {
		return berNode{}, 0, errors.New("BER: comprimento ausente")
	}
	l := int(b[off])
	off++
	if l&0x80 != 0 {
		nb := l & 0x7f
		if nb == 0 || nb > 4 || off+nb > len(b) {
			return berNode{}, 0, errors.New("BER: comprimento inválido")
		}
		l = 0
		for i := 0; i < nb; i++ {
			l = l<<8 | int(b[off])
			off++
		}
	}
	if l < 0 || off+l > len(b) {
		return berNode{}, 0, fmt.Errorf("BER: conteúdo além do buffer (%d)", l)
	}
	n.content = b[off : off+l]
	return n, off + l, nil
}

func (n berNode) children() ([]berNode, error) {
	var out []berNode
	off := 0
	for off < len(n.content) {
		c, next, err := parseBER(n.content, off)
		if err != nil {
			return out, err
		}
		out = append(out, c)
		off = next
	}
	return out, nil
}

func (n berNode) asInt() int {
	v := 0
	for _, c := range n.content {
		v = v<<8 | int(c)
	}
	return v
}
