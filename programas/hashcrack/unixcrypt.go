package main

import (
	"crypto/md5"
	"crypto/sha256"
	"crypto/sha512"
	"hash"
	"strconv"
	"strings"
)

const cryptAlphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func b64From(src []byte, order []int) string {
	var sb strings.Builder
	for i := 0; i < len(order); i += 3 {
		k := 3
		if i+k > len(order) {
			k = len(order) - i
		}
		var v uint
		for j := 0; j < k; j++ {
			v |= uint(src[order[i+j]]) << (8 * uint(k-1-j))
		}
		for j := 0; j < k+1; j++ {
			sb.WriteByte(cryptAlphabet[v&0x3f])
			v >>= 6
		}
	}
	return sb.String()
}

func md5crypt(password, salt string) string {
	const magic = "$1$"
	pw := []byte(password)
	saltB := []byte(salt)

	b := md5.New()
	b.Write(pw)
	b.Write(saltB)
	b.Write(pw)
	inner := b.Sum(nil)

	a := md5.New()
	a.Write(pw)
	a.Write([]byte(magic))
	a.Write(saltB)
	for i := len(pw); i > 0; i -= 16 {
		if i > 16 {
			a.Write(inner[:16])
		} else {
			a.Write(inner[:i])
		}
	}
	for i := len(pw); i != 0; i >>= 1 {
		if i&1 != 0 {
			a.Write([]byte{0})
		} else {
			a.Write(pw[:1])
		}
	}
	sum := a.Sum(nil)

	for i := 0; i < 1000; i++ {
		c := md5.New()
		if i&1 != 0 {
			c.Write(pw)
		} else {
			c.Write(sum)
		}
		if i%3 != 0 {
			c.Write(saltB)
		}
		if i%7 != 0 {
			c.Write(pw)
		}
		if i&1 != 0 {
			c.Write(sum)
		} else {
			c.Write(pw)
		}
		sum = c.Sum(nil)
	}

	order := []int{0, 6, 12, 1, 7, 13, 2, 8, 14, 3, 9, 15, 4, 10, 5, 11}
	enc := b64From(sum, order)
	return magic + salt + "$" + enc
}

type shaCryptParams struct {
	magic   string
	newHash func() hash.Hash
	size    int
	order   []int
}

var sha256Params = shaCryptParams{
	magic: "$5$", newHash: sha256.New, size: 32,
	order: []int{0, 10, 20, 21, 1, 11, 12, 22, 2, 3, 13, 23, 24, 4, 14, 15, 25, 5,
		6, 16, 26, 27, 7, 17, 18, 28, 8, 9, 19, 29, 31, 30},
}

var sha512Params = shaCryptParams{
	magic: "$6$", newHash: sha512.New, size: 64,
	order: []int{0, 21, 42, 22, 43, 1, 44, 2, 23, 3, 24, 45, 25, 46, 4, 47, 5, 26,
		6, 27, 48, 28, 49, 7, 50, 8, 29, 9, 30, 51, 31, 52, 10, 53, 11, 32, 12, 33,
		54, 34, 55, 13, 56, 14, 35, 15, 36, 57, 37, 58, 16, 59, 17, 38, 18, 39, 60,
		40, 61, 19, 62, 20, 41, 63},
}

func shaCrypt(p shaCryptParams, password, salt string, rounds int, roundsGiven bool) string {
	pw := []byte(password)
	saltB := []byte(salt)
	if len(saltB) > 16 {
		saltB = saltB[:16]
	}

	b := p.newHash()
	b.Write(pw)
	b.Write(saltB)
	b.Write(pw)
	sumB := b.Sum(nil)

	a := p.newHash()
	a.Write(pw)
	a.Write(saltB)
	for i := len(pw); i > 0; i -= p.size {
		if i > p.size {
			a.Write(sumB)
		} else {
			a.Write(sumB[:i])
		}
	}
	for i := len(pw); i > 0; i >>= 1 {
		if i&1 != 0 {
			a.Write(sumB)
		} else {
			a.Write(pw)
		}
	}
	sumA := a.Sum(nil)

	dp := p.newHash()
	for i := 0; i < len(pw); i++ {
		dp.Write(pw)
	}
	sumDP := dp.Sum(nil)
	seqP := seqBytes(sumDP, len(pw), p.size)

	ds := p.newHash()
	for i := 0; i < 16+int(sumA[0]); i++ {
		ds.Write(saltB)
	}
	sumDS := ds.Sum(nil)
	seqS := seqBytes(sumDS, len(saltB), p.size)

	cur := sumA
	for i := 0; i < rounds; i++ {
		c := p.newHash()
		if i&1 != 0 {
			c.Write(seqP)
		} else {
			c.Write(cur)
		}
		if i%3 != 0 {
			c.Write(seqS)
		}
		if i%7 != 0 {
			c.Write(seqP)
		}
		if i&1 != 0 {
			c.Write(cur)
		} else {
			c.Write(seqP)
		}
		cur = c.Sum(nil)
	}

	enc := b64From(cur, p.order)
	out := p.magic
	if roundsGiven {
		out += "rounds=" + strconv.Itoa(rounds) + "$"
	}
	return out + string(saltB) + "$" + enc
}

func seqBytes(sum []byte, total, size int) []byte {
	out := make([]byte, 0, total)
	for i := total; i > 0; i -= size {
		if i > size {
			out = append(out, sum...)
		} else {
			out = append(out, sum[:i]...)
		}
	}
	return out
}

func verifyUnixCrypt(password, encoded string) (bool, bool) {
	parts := strings.Split(encoded, "$")
	if len(parts) < 4 {
		return false, false
	}
	id := parts[1]
	rest := parts[2:]
	rounds := 5000
	roundsGiven := false
	if strings.HasPrefix(rest[0], "rounds=") {
		if v, err := strconv.Atoi(strings.TrimPrefix(rest[0], "rounds=")); err == nil {
			rounds = v
			roundsGiven = true
		}
		rest = rest[1:]
	}
	if len(rest) < 1 {
		return false, false
	}
	salt := rest[0]

	var got string
	switch id {
	case "1":
		got = md5crypt(password, salt)
	case "5":
		if rounds < 1000 {
			rounds = 1000
		} else if rounds > 999999999 {
			rounds = 999999999
		}
		got = shaCrypt(sha256Params, password, salt, rounds, roundsGiven)
	case "6":
		if rounds < 1000 {
			rounds = 1000
		} else if rounds > 999999999 {
			rounds = 999999999
		}
		got = shaCrypt(sha512Params, password, salt, rounds, roundsGiven)
	default:
		return false, false
	}
	return got == encoded, true
}
