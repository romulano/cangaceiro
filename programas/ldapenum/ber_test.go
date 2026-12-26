package main

import (
	"bufio"
	"bytes"
	"net"
	"testing"
	"time"
)

// length long-form com 8 bytes 0xFF: antes acumulava negativo e b[off:off+l] panic.
func TestParseBERHostileLength(t *testing.T) {
	b := []byte{0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	if _, _, err := parseBER(b, 0); err == nil {
		t.Fatal("esperava erro para length long-form com número de bytes absurdo")
	}
}

func TestPeekLenHostileLength(t *testing.T) {
	data := []byte{0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	l := &ldapConn{br: bufio.NewReader(bytes.NewReader(data))}
	if _, _, err := l.peekLen(); err == nil {
		t.Fatal("esperava erro em peekLen para length absurdo")
	}
}

// total gigante (quase 2 GiB) não pode virar make([]byte, ...) — tem de ser rejeitado.
func TestReadMessageRejectsHugeLength(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	data := []byte{0x30, 0x84, 0x7f, 0xff, 0xff, 0xff}
	l := &ldapConn{c: client, br: bufio.NewReader(bytes.NewReader(data)), to: time.Second}
	if _, err := l.readMessage(); err == nil {
		t.Fatal("esperava erro para tamanho de mensagem absurdo")
	}
}
