package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

type conn struct {
	c      net.Conn
	reqID  int32
	tmo    time.Duration
	authOK bool
}

func dial(ctx context.Context, addr string, tmo time.Duration) (*conn, error) {
	d := net.Dialer{Timeout: tmo}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return &conn{c: c, tmo: tmo}, nil
}

func (k *conn) Close() { k.c.Close() }

func (k *conn) cmd(doc D) (map[string]any, error) {
	body := encodeDoc(doc)

	k.reqID++
	msg := make([]byte, 0, len(body)+21)
	msg = binary.LittleEndian.AppendUint32(msg, uint32(len(body)+21))
	msg = binary.LittleEndian.AppendUint32(msg, uint32(k.reqID))
	msg = binary.LittleEndian.AppendUint32(msg, 0)
	msg = binary.LittleEndian.AppendUint32(msg, 2013)
	msg = binary.LittleEndian.AppendUint32(msg, 0)
	msg = append(msg, 0)
	msg = append(msg, body...)

	k.c.SetDeadline(time.Now().Add(k.tmo))
	if _, err := k.c.Write(msg); err != nil {
		return nil, fmt.Errorf("escrita: %w", err)
	}

	hdr := make([]byte, 16)
	if _, err := io.ReadFull(k.c, hdr); err != nil {
		return nil, fmt.Errorf("cabeçalho: %w", err)
	}
	total := int(binary.LittleEndian.Uint32(hdr))
	if total < 16 || total > 64<<20 {
		return nil, fmt.Errorf("tamanho de resposta implausível: %d", total)
	}
	rest := make([]byte, total-16)
	if _, err := io.ReadFull(k.c, rest); err != nil {
		return nil, fmt.Errorf("corpo: %w", err)
	}
	op := binary.LittleEndian.Uint32(hdr[12:])
	if op != 2013 {
		return nil, fmt.Errorf("opcode %d inesperado (esperava OP_MSG)", op)
	}
	if len(rest) < 5 {
		return nil, fmt.Errorf("seção truncada")
	}
	if rest[4] != 0 {
		return nil, fmt.Errorf("seção kind=%d não suportada", rest[4])
	}
	m, _, err := decodeDoc(rest[5:])
	return m, err
}

func okOf(m map[string]any) bool {
	switch v := m["ok"].(type) {
	case float64:
		return v == 1
	case int32:
		return v == 1
	case int64:
		return v == 1
	case bool:
		return v
	}
	return false
}

func errOf(m map[string]any) string {
	if s, ok := m["errmsg"].(string); ok {
		return s
	}
	return "resposta sem ok e sem errmsg"
}

func pbkdf2(pass, salt []byte, iter, dkLen int, h func() hash.Hash) []byte {
	var out []byte
	for block := 1; len(out) < dkLen; block++ {
		mac := hmac.New(h, pass)
		mac.Write(salt)
		var bo [4]byte
		binary.BigEndian.PutUint32(bo[:], uint32(block))
		mac.Write(bo[:])
		u := mac.Sum(nil)
		t := append([]byte(nil), u...)
		for i := 1; i < iter; i++ {
			mac = hmac.New(h, pass)
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:dkLen]
}

func hmacSum(h func() hash.Hash, key, data []byte) []byte {
	m := hmac.New(h, key)
	m.Write(data)
	return m.Sum(nil)
}

func mongoSHA1Password(user, pass string) string {
	s := md5.Sum([]byte(user + ":mongo:" + pass))
	return hex.EncodeToString(s[:])
}

func nonce() string {
	b := make([]byte, 18)
	rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

func (k *conn) auth(db, user, pass, mech string) error {
	var h func() hash.Hash
	var secret string
	switch mech {
	case "SCRAM-SHA-256":
		h, secret = sha256.New, pass
	case "SCRAM-SHA-1":
		h, secret = sha1.New, mongoSHA1Password(user, pass)
	default:
		return fmt.Errorf("mecanismo %q desconhecido", mech)
	}

	esc := strings.NewReplacer("=", "=3D", ",", "=2C").Replace(user)
	cnonce := nonce()
	firstBare := "n=" + esc + ",r=" + cnonce
	clientFirst := "n,," + firstBare

	resp, err := k.cmd(D{
		{"saslStart", int32(1)},
		{"mechanism", mech},
		{"payload", binVal{sub: 0, data: []byte(clientFirst)}},
		{"options", D{{"skipEmptyExchange", true}}},
		{"$db", db},
	})
	if err != nil {
		return err
	}
	if !okOf(resp) {
		return fmt.Errorf("saslStart: %s", errOf(resp))
	}

	serverFirst, err := payloadOf(resp)
	if err != nil {
		return err
	}
	var rnonce, salt64 string
	iter := 0
	for _, part := range strings.Split(serverFirst, ",") {
		if len(part) < 2 {
			continue
		}
		switch part[:2] {
		case "r=":
			rnonce = part[2:]
		case "s=":
			salt64 = part[2:]
		case "i=":
			iter, _ = strconv.Atoi(part[2:])
		}
	}
	if rnonce == "" || salt64 == "" || iter <= 0 {
		return fmt.Errorf("server-first malformado: %q", serverFirst)
	}
	if !strings.HasPrefix(rnonce, cnonce) {
		return fmt.Errorf("nonce do servidor não estende o do cliente")
	}
	salt, err := base64.StdEncoding.DecodeString(salt64)
	if err != nil {
		return fmt.Errorf("salt inválido: %w", err)
	}

	saltedPass := pbkdf2([]byte(secret), salt, iter, h().Size(), h)
	clientKey := hmacSum(h, saltedPass, []byte("Client Key"))
	sk := h()
	sk.Write(clientKey)
	storedKey := sk.Sum(nil)

	finalNoProof := "c=biws,r=" + rnonce
	authMsg := firstBare + "," + serverFirst + "," + finalNoProof
	clientSig := hmacSum(h, storedKey, []byte(authMsg))
	proof := make([]byte, len(clientKey))
	for i := range clientKey {
		proof[i] = clientKey[i] ^ clientSig[i]
	}
	clientFinal := finalNoProof + ",p=" + base64.StdEncoding.EncodeToString(proof)

	convID := resp["conversationId"]
	resp2, err := k.cmd(D{
		{"saslContinue", int32(1)},
		{"conversationId", convID},
		{"payload", binVal{sub: 0, data: []byte(clientFinal)}},
		{"$db", db},
	})
	if err != nil {
		return err
	}
	if !okOf(resp2) {
		return fmt.Errorf("saslContinue: %s", errOf(resp2))
	}

	if sf, err := payloadOf(resp2); err == nil {
		for _, part := range strings.Split(sf, ",") {
			if strings.HasPrefix(part, "v=") {
				serverKey := hmacSum(h, saltedPass, []byte("Server Key"))
				want := base64.StdEncoding.EncodeToString(hmacSum(h, serverKey, []byte(authMsg)))
				if part[2:] != want {
					return fmt.Errorf("assinatura do servidor não confere")
				}
			}
		}
	}

	if d, ok := resp2["done"].(bool); ok && !d {
		resp3, err := k.cmd(D{
			{"saslContinue", int32(1)},
			{"conversationId", convID},
			{"payload", binVal{sub: 0, data: []byte{}}},
			{"$db", db},
		})
		if err != nil {
			return err
		}
		if !okOf(resp3) {
			return fmt.Errorf("saslContinue final: %s", errOf(resp3))
		}
	}

	k.authOK = true
	return nil
}

func payloadOf(m map[string]any) (string, error) {
	switch p := m["payload"].(type) {
	case binVal:
		return string(p.data), nil
	case string:
		if b, err := base64.StdEncoding.DecodeString(p); err == nil {
			return string(b), nil
		}
		return p, nil
	}
	return "", fmt.Errorf("resposta sem payload SASL")
}

func autenticar(ctx context.Context, addr, db, user, pass string, tmo time.Duration) (*conn, string, error) {
	var ultimo error
	for _, mech := range []string{"SCRAM-SHA-256", "SCRAM-SHA-1"} {
		k, err := dial(ctx, addr, tmo)
		if err != nil {
			return nil, "", err
		}
		if err := k.auth(db, user, pass, mech); err != nil {
			ultimo = fmt.Errorf("%s: %w", mech, err)
			k.Close()
			continue
		}
		return k, mech, nil
	}
	return nil, "", ultimo
}

func isTruncated(b []byte) bool { return bytes.Contains(b, []byte("truncad")) }
