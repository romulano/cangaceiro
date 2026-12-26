package main

import (
	"bufio"
	"bytes"
	"testing"
)

func TestReadMessageRejeitaQuadroGigante(t *testing.T) {
	// cabeçalho WS alegando length de 64 bits próximo do máximo (texto, não mascarado)
	raw := []byte{0x81, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
	w := &wsConn{r: bufio.NewReader(bytes.NewReader(raw))}
	if _, _, err := w.readMessage(); err == nil {
		t.Fatal("esperava erro para quadro acima do teto, veio nil")
	}
}

func TestReadMessageQuadroNormal(t *testing.T) {
	raw := []byte{0x81, 0x02, 'o', 'i'}
	w := &wsConn{r: bufio.NewReader(bytes.NewReader(raw))}
	op, data, err := w.readMessage()
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if op != 0x1 || string(data) != "oi" {
		t.Fatalf("esperava (0x1,\"oi\"), veio (0x%x,%q)", op, data)
	}
}
