package main

import "encoding/binary"

// md4 implementa o RFC 1320 (necessário para o hash NT = MD4(UTF-16LE(senha))).
// MD4 não está na biblioteca padrão do Go; esta é a mesma implementação usada
// pelas ferramentas SMB do arsenal.
func md4(data []byte) [16]byte {
	var a, b, c, d uint32 = 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476

	ml := uint64(len(data)) * 8
	msg := make([]byte, len(data), len(data)+72)
	copy(msg, data)
	msg = append(msg, 0x80)
	for len(msg)%64 != 56 {
		msg = append(msg, 0)
	}
	msg = binary.LittleEndian.AppendUint64(msg, ml)

	var x [16]uint32
	rol := func(v uint32, s uint) uint32 { return v<<s | v>>(32-s) }

	for i := 0; i < len(msg); i += 64 {
		block := msg[i : i+64]
		for j := 0; j < 16; j++ {
			x[j] = binary.LittleEndian.Uint32(block[j*4:])
		}
		aa, bb, cc, dd := a, b, c, d

		ff := func(a, b, c, d, xk uint32, s uint) uint32 {
			return rol(a+((b&c)|(^b&d))+xk, s)
		}
		gg := func(a, b, c, d, xk uint32, s uint) uint32 {
			return rol(a+((b&c)|(b&d)|(c&d))+xk+0x5a827999, s)
		}
		hh := func(a, b, c, d, xk uint32, s uint) uint32 {
			return rol(a+(b^c^d)+xk+0x6ed9eba1, s)
		}

		for _, k := range []int{0, 4, 8, 12} {
			a = ff(a, b, c, d, x[k], 3)
			d = ff(d, a, b, c, x[k+1], 7)
			c = ff(c, d, a, b, x[k+2], 11)
			b = ff(b, c, d, a, x[k+3], 19)
		}
		for _, k := range []int{0, 1, 2, 3} {
			a = gg(a, b, c, d, x[k], 3)
			d = gg(d, a, b, c, x[k+4], 5)
			c = gg(c, d, a, b, x[k+8], 9)
			b = gg(b, c, d, a, x[k+12], 13)
		}
		for _, k := range []int{0, 2, 1, 3} {
			a = hh(a, b, c, d, x[k], 3)
			d = hh(d, a, b, c, x[k+8], 9)
			c = hh(c, d, a, b, x[k+4], 11)
			b = hh(b, c, d, a, x[k+12], 15)
		}

		a += aa
		b += bb
		c += cc
		d += dd
	}

	var out [16]byte
	binary.LittleEndian.PutUint32(out[0:], a)
	binary.LittleEndian.PutUint32(out[4:], b)
	binary.LittleEndian.PutUint32(out[8:], c)
	binary.LittleEndian.PutUint32(out[12:], d)
	return out
}

// ntlmBytes devolve o hash NT (MD4 do UTF-16LE da senha).
func ntlmBytes(pw string) [16]byte {
	u := make([]byte, 0, len(pw)*2)
	for _, r := range pw {
		if r > 0xffff {
			r = 0xfffd
		}
		u = append(u, byte(r), byte(r>>8))
	}
	return md4(u)
}
