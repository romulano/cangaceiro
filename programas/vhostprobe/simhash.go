package main

const (
	simBits    = 64
	simMaxBody = 256 << 10
)

func SimHash(body []byte) uint64 {
	if len(body) > simMaxBody {
		body = body[:simMaxBody]
	}
	var v [simBits]int
	var tok [64]byte
	n := 0

	flush := func() {
		if n == 0 {
			return
		}
		h := fnv1a(tok[:n])
		n = 0
		for i := 0; i < simBits; i++ {
			if h&(1<<uint(i)) != 0 {
				v[i]++
			} else {
				v[i]--
			}
		}
	}

	for _, c := range body {
		switch {
		case c >= 'A' && c <= 'Z':
			c += 'a' - 'A'
			fallthrough
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			if n < len(tok) {
				tok[n] = c
				n++
			}
		default:
			flush()
		}
	}
	flush()

	var out uint64
	for i := 0; i < simBits; i++ {
		if v[i] > 0 {
			out |= 1 << uint(i)
		}
	}
	return out
}

func Hamming(a, b uint64) int {
	x := a ^ b
	n := 0
	for x != 0 {
		x &= x - 1
		n++
	}
	return n
}

func fnv1a(b []byte) uint64 {
	const (
		offset = 14695981039346656037
		prime  = 1099511628211
	)
	h := uint64(offset)
	for _, c := range b {
		h ^= uint64(c)
		h *= prime
	}
	return h
}

const hexDigits = "0123456789abcdef"

func SimHashHex(h uint64) string {
	var b [16]byte
	for i := 15; i >= 0; i-- {
		b[i] = hexDigits[h&0xf]
		h >>= 4
	}
	return string(b[:])
}

func ParseSimHash(s string) (uint64, bool) {
	if len(s) != 16 {
		return 0, false
	}
	var h uint64
	for i := 0; i < 16; i++ {
		c := s[i]
		var d uint64
		switch {
		case c >= '0' && c <= '9':
			d = uint64(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint64(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = uint64(c-'A') + 10
		default:
			return 0, false
		}
		h = h<<4 | d
	}
	return h, true
}
