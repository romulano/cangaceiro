package main

import "testing"

// Resposta hostil: length long-form com 8 bytes 0xFF. Antes da correção o
// acumulador estourava para negativo e b[off:off+l] causava panic.
func TestParseTLVHostileLength(t *testing.T) {
	b := []byte{0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	if _, _, err := parseTLV(b, 0); err == nil {
		t.Fatal("esperava erro para length long-form com número de bytes absurdo")
	}
}

// length long-form de 4 bytes com valor gigante aponta além do buffer.
func TestParseTLVLengthBeyondBuffer(t *testing.T) {
	b := []byte{0x30, 0x84, 0x7f, 0xff, 0xff, 0xff}
	if _, _, err := parseTLV(b, 0); err == nil {
		t.Fatal("esperava erro para conteúdo além do buffer")
	}
}
