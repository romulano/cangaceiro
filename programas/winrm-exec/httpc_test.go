package main

import (
	"bufio"
	"strings"
	"testing"
)

// TestReadResponseContentLengthCap: um Content-Length absurdo (ou que estoura o int)
// tem de virar erro, não makeslice panic / alocação gigante antes da autenticação.
func TestReadResponseContentLengthCap(t *testing.T) {
	for _, cl := range []string{"99999999999999999999", "1073741824", "-1"} {
		br := bufio.NewReader(strings.NewReader("HTTP/1.1 200 OK\r\nContent-Length: " + cl + "\r\n\r\n"))
		if _, _, _, err := readResponse(br); err == nil {
			t.Fatalf("Content-Length %q deveria ser recusado", cl)
		}
	}
}

// TestReadResponseContentLengthOK: o caminho normal continua lendo o corpo.
func TestReadResponseContentLengthOK(t *testing.T) {
	br := bufio.NewReader(strings.NewReader("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"))
	_, _, rb, err := readResponse(br)
	if err != nil {
		t.Fatalf("resposta válida: %v", err)
	}
	if string(rb) != "hello" {
		t.Fatalf("corpo = %q", rb)
	}
}

// TestReadChunkedCap: um chunk-size enorme (MaxInt64) ou acima do teto tem de virar
// erro, não panic no make.
func TestReadChunkedCap(t *testing.T) {
	for _, sz := range []string{"7fffffffffffffff", "10000000"} {
		br := bufio.NewReader(strings.NewReader(sz + "\r\n"))
		if _, err := readChunked(br); err == nil {
			t.Fatalf("chunk-size %q deveria ser recusado", sz)
		}
	}
}

// TestReadChunkedOK: o caminho feliz do chunked continua funcionando.
func TestReadChunkedOK(t *testing.T) {
	br := bufio.NewReader(strings.NewReader("5\r\nhello\r\n0\r\n\r\n"))
	out, err := readChunked(br)
	if err != nil {
		t.Fatalf("chunked válido: %v", err)
	}
	if string(out) != "hello" {
		t.Fatalf("corpo = %q", out)
	}
}
