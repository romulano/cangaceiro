package main

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestNativePasswordEhDeterministica(t *testing.T) {
	salt := []byte("abcdefghijklmnopqrst")
	got := hex.EncodeToString(nativa("senha123", salt))
	if len(got) != 40 {
		t.Fatalf("resposta com %d dígitos (esperado 40): %s", len(got), got)
	}
	if got != hex.EncodeToString(nativa("senha123", salt)) {
		t.Fatal("não é determinística")
	}
	if nativa("senha123", salt) == nil {
		t.Fatal("resposta vazia para senha não vazia")
	}
	if r := nativa("", salt); r != nil {
		t.Fatalf("senha vazia gerou %d bytes", len(r))
	}
	if bytes.Equal(nativa("a", salt), nativa("b", salt)) {
		t.Fatal("senhas diferentes produziram a mesma resposta")
	}
}

func TestSha2ScrambleTamanhoESenhaVazia(t *testing.T) {
	salt := []byte("0123456789abcdefghij")
	if r := sha2Scramble("x", salt); len(r) != 32 {
		t.Fatalf("caching_sha2 deveria ter 32 bytes, tem %d", len(r))
	}
	if r := sha2Scramble("", salt); r != nil {
		t.Fatal("senha vazia deveria mandar resposta vazia")
	}
}

func TestLerHandshakeV10(t *testing.T) {
	p := montarHandshake("11.8.8-MariaDB", []byte("12345678"), []byte("901234567890"), "mysql_native_password")
	h, err := lerHandshake(p)
	if err != nil {
		t.Fatal(err)
	}
	if h.versao != "11.8.8-MariaDB" {
		t.Fatalf("versao=%q", h.versao)
	}
	if string(h.salt) != "12345678901234567890" {
		t.Fatalf("salt=%q (as duas partes precisam ser concatenadas)", h.salt)
	}
	if h.plugin != "mysql_native_password" {
		t.Fatalf("plugin=%q", h.plugin)
	}
}

func TestHandshakeComErroDeHostBloqueado(t *testing.T) {
	p := append([]byte{0xFF, 0x69, 0x04}, []byte("Host '10.0.0.1' is blocked")...)
	_, err := lerHandshake(p)
	e, ok := err.(*erroMySQL)
	if !ok || e.codigo != errHostBlocked {
		t.Fatalf("err=%v (esperado erroMySQL 1129)", err)
	}
	v, det, _ := classificarErro(e)
	if v != vBloqueado {
		t.Fatalf("1129 deveria PARAR a varredura: v=%d det=%q", v, det)
	}
}

func TestClassificarErro(t *testing.T) {
	casos := []struct {
		codigo   int
		esperado veredito
	}{
		{errAccessDenied, vRecusado},
		{errDBAccessDenied, vAceito},
		{errHostNotAllowed, vBloqueado},
		{errHostBlocked, vBloqueado},
		{errTooManyConns, vBloqueado},
		{errUserLimit, vBloqueado},
		{errSecureTransport, vBloqueado},
		{9999, vIndefinido},
	}
	for _, c := range casos {
		v, det, _ := classificarErro(&erroMySQL{codigo: c.codigo, msg: "x"})
		if v != c.esperado {
			t.Errorf("erro %d: veredito %d, esperado %d (%s)", c.codigo, v, c.esperado, det)
		}
	}
}

func TestLerLenEnc(t *testing.T) {
	casos := []struct {
		in    []byte
		valor uint64
		usado int
	}{
		{[]byte{5}, 5, 1},
		{[]byte{0xFC, 0x10, 0x01}, 272, 3},
		{[]byte{0xFD, 0x01, 0x00, 0x01}, 65537, 4},
	}
	for _, c := range casos {
		v, u, err := lerLenEnc(c.in)
		if err != nil || v != c.valor || u != c.usado {
			t.Errorf("%v → (%d,%d,%v), esperado (%d,%d)", c.in, v, u, err, c.valor, c.usado)
		}
	}
	if _, _, err := lerLenEnc(nil); err == nil {
		t.Error("entrada vazia deveria dar erro")
	}
}

func montarHandshake(versao string, salt1, salt2 []byte, plugin string) []byte {
	var b bytes.Buffer
	b.WriteByte(10)
	b.WriteString(versao)
	b.WriteByte(0)
	b.Write([]byte{1, 0, 0, 0})
	b.Write(salt1)
	b.WriteByte(0)
	b.Write([]byte{0xFF, 0xF7})
	b.WriteByte(0x21)
	b.Write([]byte{0x02, 0x00})
	b.Write([]byte{0xFF, 0x81})
	b.WriteByte(byte(len(salt1) + len(salt2) + 1))
	b.Write(make([]byte, 10))
	b.Write(salt2)
	b.WriteByte(0)
	b.WriteString(plugin)
	b.WriteByte(0)
	return b.Bytes()
}
