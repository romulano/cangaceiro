package main

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

const (
	ntNegotiateUnicode    = 0x00000001
	ntNegotiateOEM        = 0x00000002
	ntRequestTarget       = 0x00000004
	ntNegotiateNTLM       = 0x00000200
	ntNegotiateAlwaysSign = 0x00008000
	ntNegotiateExtSec     = 0x00080000
	ntNegotiateVersion    = 0x02000000
	ntNegotiate128        = 0x20000000
	ntNegotiate56         = 0x80000000
)

var ntlmSignature = []byte("NTLMSSP\x00")

func ntlmType1() []byte {
	flags := uint32(ntNegotiateUnicode | ntRequestTarget | ntNegotiateNTLM |
		ntNegotiateAlwaysSign | ntNegotiateExtSec | ntNegotiateVersion | ntNegotiate128 | ntNegotiate56)
	b := make([]byte, 0, 40)
	b = append(b, ntlmSignature...)
	b = binary.LittleEndian.AppendUint32(b, 1)
	b = binary.LittleEndian.AppendUint32(b, flags)
	b = append(b, 0, 0, 0, 0, 0, 0, 0, 0)
	b = append(b, 0, 0, 0, 0, 0, 0, 0, 0)
	b = append(b, 6, 1, 0, 0, 0, 0, 0, 15)
	return b
}

type challenge struct {
	serverChallenge []byte
	targetInfo      []byte
	flags           uint32
	netbiosComputer string
	netbiosDomain   string
	dnsComputer     string
	dnsDomain       string
	dnsForest       string
	osVersion       string
}

func parseType2(b []byte) (*challenge, error) {
	if len(b) < 48 || string(b[:8]) != string(ntlmSignature) {
		return nil, errors.New("NTLM Type2 inválido")
	}
	if binary.LittleEndian.Uint32(b[8:]) != 2 {
		return nil, errors.New("mensagem não é Type2")
	}
	c := &challenge{serverChallenge: append([]byte{}, b[24:32]...)}
	c.flags = binary.LittleEndian.Uint32(b[20:24])
	tiLen := int(binary.LittleEndian.Uint16(b[40:42]))
	tiOff := int(binary.LittleEndian.Uint32(b[44:48]))
	if tiLen > 0 && tiOff+tiLen <= len(b) {
		c.targetInfo = append([]byte{}, b[tiOff:tiOff+tiLen]...)
		c.parseAVPairs()
	}
	if len(b) >= 56 {
		major, minor := b[48], b[49]
		build := binary.LittleEndian.Uint16(b[50:52])
		if major != 0 {
			c.osVersion = fmt.Sprintf("%d.%d build %d", major, minor, build)
		}
	}
	return c, nil
}

func (c *challenge) parseAVPairs() {
	b := c.targetInfo
	for i := 0; i+4 <= len(b); {
		id := binary.LittleEndian.Uint16(b[i:])
		l := int(binary.LittleEndian.Uint16(b[i+2:]))
		i += 4
		if id == 0 || i+l > len(b) {
			break
		}
		val := utf16leToString(b[i : i+l])
		switch id {
		case 1:
			c.netbiosComputer = val
		case 2:
			c.netbiosDomain = val
		case 3:
			c.dnsComputer = val
		case 4:
			c.dnsDomain = val
		case 5:
			c.dnsForest = val
		}
		i += l
	}
}

func utf16leToString(b []byte) string {
	var sb []rune
	for i := 0; i+1 < len(b); i += 2 {
		sb = append(sb, rune(uint16(b[i])|uint16(b[i+1])<<8))
	}
	return string(sb)
}

func utf16le(s string) []byte {
	out := make([]byte, 0, len(s)*2)
	for _, r := range s {
		if r > 0xffff {
			r = 0xfffd
		}
		out = append(out, byte(r), byte(r>>8))
	}
	return out
}

func hmacMD5(key, data []byte) []byte {
	h := hmac.New(md5.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func ntlmv2Response(ntHash []byte, user, domain string, serverChallenge, targetInfo, clientChallenge []byte, ts uint64) (resp, sessionKey []byte) {
	ntlmv2Hash := hmacMD5(ntHash, utf16le(upperASCII(user)+domain))

	temp := make([]byte, 0, 28+len(targetInfo)+4)
	temp = append(temp, 0x01, 0x01, 0, 0, 0, 0, 0, 0)
	temp = binary.LittleEndian.AppendUint64(temp, ts)
	temp = append(temp, clientChallenge...)
	temp = append(temp, 0, 0, 0, 0)
	temp = append(temp, targetInfo...)
	temp = append(temp, 0, 0, 0, 0)

	ntProof := hmacMD5(ntlmv2Hash, append(append([]byte{}, serverChallenge...), temp...))
	sessionKey = hmacMD5(ntlmv2Hash, ntProof)
	return append(ntProof, temp...), sessionKey
}

func ntlmType3(ntHash []byte, user, domain, workstation string, ch *challenge) ([]byte, error) {
	cc := make([]byte, 8)
	if _, err := rand.Read(cc); err != nil {
		return nil, err
	}
	ts := uint64((time.Now().UnixNano() / 100) + 116444736000000000)
	ntResp, _ := ntlmv2Response(ntHash, user, domain, ch.serverChallenge, ch.targetInfo, cc, ts)

	dom := utf16le(domain)
	usr := utf16le(user)
	ws := utf16le(workstation)
	lmResp := make([]byte, 24)

	const hdr = 8 + 4 + 6*8 + 4
	var payload []byte
	buf := func(data []byte) []byte {
		off := hdr + len(payload)
		payload = append(payload, data...)
		sb := make([]byte, 8)
		binary.LittleEndian.PutUint16(sb[0:], uint16(len(data)))
		binary.LittleEndian.PutUint16(sb[2:], uint16(len(data)))
		binary.LittleEndian.PutUint32(sb[4:], uint32(off))
		return sb
	}
	lmSB := buf(lmResp)
	ntSB := buf(ntResp)
	domSB := buf(dom)
	usrSB := buf(usr)
	wsSB := buf(ws)
	skSB := buf(nil)

	flags := uint32(ntNegotiateUnicode | ntNegotiateNTLM | ntNegotiateAlwaysSign | ntNegotiateExtSec)

	out := make([]byte, 0, hdr+len(payload))
	out = append(out, ntlmSignature...)
	out = binary.LittleEndian.AppendUint32(out, 3)
	out = append(out, lmSB...)
	out = append(out, ntSB...)
	out = append(out, domSB...)
	out = append(out, usrSB...)
	out = append(out, wsSB...)
	out = append(out, skSB...)
	out = binary.LittleEndian.AppendUint32(out, flags)
	out = append(out, payload...)
	return out, nil
}

func upperASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - 32
		}
	}
	return string(b)
}
