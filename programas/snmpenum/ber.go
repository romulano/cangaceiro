package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	tagInteger        = 0x02
	tagOctetString    = 0x04
	tagNull           = 0x05
	tagOID            = 0x06
	tagSequence       = 0x30
	tagIPAddress      = 0x40
	tagCounter32      = 0x41
	tagGauge32        = 0x42
	tagTimeTicks      = 0x43
	tagOpaque         = 0x44
	tagCounter64      = 0x46
	tagNoSuchObject   = 0x80
	tagNoSuchInstance = 0x81
	tagEndOfMibView   = 0x82

	pduGetRequest     = 0xA0
	pduGetNextRequest = 0xA1
	pduGetResponse    = 0xA2
	pduGetBulkRequest = 0xA5
)

func encodeLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var b []byte
	for v := n; v > 0; v >>= 8 {
		b = append([]byte{byte(v)}, b...)
	}
	return append([]byte{0x80 | byte(len(b))}, b...)
}

func tlv(tag byte, val []byte) []byte {
	out := make([]byte, 0, len(val)+4)
	out = append(out, tag)
	out = append(out, encodeLen(len(val))...)
	return append(out, val...)
}

func encodeInt(tag byte, v int64) []byte {
	if v == 0 {
		return tlv(tag, []byte{0})
	}
	var b []byte
	neg := v < 0
	u := uint64(v)
	if neg {
		u = uint64(-v)
	}
	for u > 0 {
		b = append([]byte{byte(u)}, b...)
		u >>= 8
	}
	if neg {
		for i := range b {
			b[i] = ^b[i]
		}
		for i := len(b) - 1; i >= 0; i-- {
			b[i]++
			if b[i] != 0 {
				break
			}
		}
		if b[0]&0x80 == 0 {
			b = append([]byte{0xff}, b...)
		}
	} else if b[0]&0x80 != 0 {
		b = append([]byte{0x00}, b...)
	}
	return tlv(tag, b)
}

func encodeOID(oid []uint32) ([]byte, error) {
	if len(oid) < 2 {
		return nil, errors.New("OID precisa de ao menos 2 componentes")
	}
	if oid[0] > 2 || oid[1] > 39 && oid[0] < 2 {
		return nil, fmt.Errorf("OID inválido: %v", oid)
	}
	body := []byte{byte(oid[0]*40 + oid[1])}
	for _, v := range oid[2:] {
		body = append(body, base128(v)...)
	}
	return tlv(tagOID, body), nil
}

func base128(v uint32) []byte {
	if v < 0x80 {
		return []byte{byte(v)}
	}
	var out []byte
	for v > 0 {
		out = append([]byte{byte(v & 0x7f)}, out...)
		v >>= 7
	}
	for i := 0; i < len(out)-1; i++ {
		out[i] |= 0x80
	}
	return out
}

type tlvVal struct {
	tag byte
	val []byte
}

func readTLV(b []byte) (tlvVal, int, error) {
	if len(b) < 2 {
		return tlvVal{}, 0, errors.New("TLV truncado")
	}
	tag := b[0]
	l := int(b[1])
	off := 2
	if l&0x80 != 0 {
		n := l & 0x7f
		if n == 0 || n > 4 || len(b) < 2+int(n) {
			return tlvVal{}, 0, errors.New("comprimento BER inválido")
		}
		l = 0
		for i := 0; i < int(n); i++ {
			l = l<<8 | int(b[2+i])
		}
		off = 2 + int(n)
	}
	if len(b) < off+l {
		return tlvVal{}, 0, fmt.Errorf("valor truncado (esperava %d, tem %d)", l, len(b)-off)
	}
	return tlvVal{tag: tag, val: b[off : off+l]}, off + l, nil
}

func decodeInt(b []byte) int64 {
	if len(b) == 0 {
		return 0
	}
	v := int64(0)
	if b[0]&0x80 != 0 {
		v = -1
	}
	for _, c := range b {
		v = v<<8 | int64(c)
	}
	return v
}

func decodeUint(b []byte) uint64 {
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return v
}

func decodeOID(b []byte) []uint32 {
	if len(b) == 0 {
		return nil
	}
	out := []uint32{uint32(b[0]) / 40, uint32(b[0]) % 40}
	var cur uint32
	for _, c := range b[1:] {
		cur = cur<<7 | uint32(c&0x7f)
		if c&0x80 == 0 {
			out = append(out, cur)
			cur = 0
		}
	}
	return out
}

func parseOID(s string) ([]uint32, error) {
	s = strings.TrimSpace(strings.TrimPrefix(s, "."))
	if s == "" {
		return nil, errors.New("OID vazio")
	}
	parts := strings.Split(s, ".")
	out := make([]uint32, 0, len(parts))
	for _, p := range parts {
		v, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("componente inválido %q em %q", p, s)
		}
		out = append(out, uint32(v))
	}
	if len(out) < 2 {
		return nil, fmt.Errorf("OID %q curto demais", s)
	}
	return out, nil
}

func oidString(o []uint32) string {
	var sb strings.Builder
	for i, v := range o {
		if i > 0 {
			sb.WriteByte('.')
		}
		sb.WriteString(strconv.FormatUint(uint64(v), 10))
	}
	return sb.String()
}

func hasPrefix(a, p []uint32) bool {
	if len(a) < len(p) {
		return false
	}
	for i := range p {
		if a[i] != p[i] {
			return false
		}
	}
	return true
}

func oidLess(a, b []uint32) bool {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}
