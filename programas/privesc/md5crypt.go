package main

import (
	"crypto/md5"
)

func md5crypt(senha, salt string) string {
	const magic = "$1$"
	pw := []byte(senha)
	sal := []byte(salt)

	h := md5.New()
	h.Write(pw)
	h.Write([]byte(magic))
	h.Write(sal)

	alt := md5.New()
	alt.Write(pw)
	alt.Write(sal)
	alt.Write(pw)
	final := alt.Sum(nil)

	for i := len(pw); i > 0; i -= 16 {
		n := 16
		if i < 16 {
			n = i
		}
		h.Write(final[:n])
	}
	for i := len(pw); i != 0; i >>= 1 {
		if i&1 != 0 {
			h.Write([]byte{0})
		} else {
			h.Write(pw[:1])
		}
	}
	final = h.Sum(nil)

	for i := 0; i < 1000; i++ {
		c := md5.New()
		if i&1 != 0 {
			c.Write(pw)
		} else {
			c.Write(final)
		}
		if i%3 != 0 {
			c.Write(sal)
		}
		if i%7 != 0 {
			c.Write(pw)
		}
		if i&1 != 0 {
			c.Write(final)
		} else {
			c.Write(pw)
		}
		final = c.Sum(nil)
	}

	out := make([]byte, 0, 34)
	out = append(out, magic...)
	out = append(out, sal...)
	out = append(out, '$')
	for _, grupo := range [][3]int{{0, 6, 12}, {1, 7, 13}, {2, 8, 14}, {3, 9, 15}, {4, 10, 5}} {
		v := uint(final[grupo[0]])<<16 | uint(final[grupo[1]])<<8 | uint(final[grupo[2]])
		out = to64(out, v, 4)
	}
	out = to64(out, uint(final[11]), 2)
	return string(out)
}

const itoa64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func to64(dst []byte, v uint, n int) []byte {
	for ; n > 0; n-- {
		dst = append(dst, itoa64[v&0x3f])
		v >>= 6
	}
	return dst
}
