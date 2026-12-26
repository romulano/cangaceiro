package main

import (
	"bufio"
	"net"
	"testing"
	"time"
)

// Um mapa RESP3 com contagem negativa (%-1) não pode estourar o make([]any,0,n*2).
func TestReadReplyMapaNegativoNaoPanica(t *testing.T) {
	cli, srv := net.Pipe()
	defer cli.Close()
	defer srv.Close()
	go func() { srv.Write([]byte("%-1\r\n")) }()
	rc := &conn{c: cli, br: bufio.NewReader(cli), to: 2 * time.Second}
	v, err := rc.readReply()
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if v != nil {
		t.Fatalf("mapa negativo deveria virar nil, veio %#v", v)
	}
}
