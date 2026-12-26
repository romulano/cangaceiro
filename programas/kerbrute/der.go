package main

import (
	"errors"
	"fmt"
)

const (
	tagInteger    = 0x02
	tagBitString  = 0x03
	tagOctet      = 0x04
	tagGeneralStr = 0x1b
	tagGenTime    = 0x18
	tagSequence   = 0x30
)

func tlv(tag byte, content []byte) []byte {
	out := []byte{tag}
	out = append(out, encodeLen(len(content))...)
	return append(out, content...)
}

func encodeLen(n int) []byte {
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

func ctx(n int, content []byte) []byte { return tlv(0xA0|byte(n), content) }

func app(n int, content []byte) []byte { return tlv(0x60|byte(n), content) }

func derInt(v int) []byte {
	if v == 0 {
		return tlv(tagInteger, []byte{0})
	}
	var b []byte
	neg := v < 0
	uv := v
	if neg {
		uv = -v
	}
	for uv > 0 {
		b = append([]byte{byte(uv & 0xff)}, b...)
		uv >>= 8
	}
	if b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return tlv(tagInteger, b)
}

func derGeneralString(s string) []byte { return tlv(tagGeneralStr, []byte(s)) }
func derGenTime(s string) []byte       { return tlv(tagGenTime, []byte(s)) }
func derOctet(b []byte) []byte         { return tlv(tagOctet, b) }
func derSeq(parts ...[]byte) []byte {
	var content []byte
	for _, p := range parts {
		content = append(content, p...)
	}
	return tlv(tagSequence, content)
}

func derBitString(b []byte) []byte {
	return tlv(tagBitString, append([]byte{0}, b...))
}

type derNode struct {
	tag      byte
	class    byte
	num      int
	compound bool
	content  []byte
	full     []byte
}

func parseTLV(b []byte, off int) (derNode, int, error) {
	if off >= len(b) {
		return derNode{}, 0, errors.New("DER: fim inesperado")
	}
	tag := b[off]
	n := derNode{tag: tag, class: tag >> 6, num: int(tag & 0x1f), compound: tag&0x20 != 0}
	off++
	if off >= len(b) {
		return derNode{}, 0, errors.New("DER: comprimento ausente")
	}
	l := int(b[off])
	off++
	if l&0x80 != 0 {
		nbytes := l & 0x7f
		if nbytes == 0 || nbytes > 4 || off+nbytes > len(b) {
			return derNode{}, 0, errors.New("DER: comprimento longo inválido")
		}
		l = 0
		for i := 0; i < nbytes; i++ {
			l = l<<8 | int(b[off])
			off++
		}
	}
	if l < 0 || off+l > len(b) {
		return derNode{}, 0, fmt.Errorf("DER: conteúdo além do buffer (len=%d)", l)
	}
	n.content = b[off : off+l]
	n.full = b[off-headerLen(l) : off+l]
	return n, off + l, nil
}

func headerLen(l int) int {
	if l < 0x80 {
		return 2
	}
	h := 2
	for l > 0 {
		h++
		l >>= 8
	}
	return h
}

func (n derNode) children() ([]derNode, error) {
	var out []derNode
	off := 0
	for off < len(n.content) {
		c, next, err := parseTLV(n.content, off)
		if err != nil {
			return out, err
		}
		out = append(out, c)
		off = next
	}
	return out, nil
}

func (n derNode) asInt() int {
	v := 0
	for _, c := range n.content {
		v = v<<8 | int(c)
	}
	return v
}

func findContextChild(seq derNode, want int) (derNode, bool) {
	kids, err := seq.children()
	if err != nil {
		return derNode{}, false
	}
	for _, k := range kids {
		if k.class == 2 && k.num == want {
			return k, true
		}
	}
	return derNode{}, false
}
