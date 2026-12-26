package main

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

// NEGOTIATE com status success mas corpo de apenas 4 bytes (< 6) não pode
// estourar ao ler nb[4:].
func TestNegotiateCorpoCurtoNaoPanica(t *testing.T) {
	cli, srv := net.Pipe()
	defer cli.Close()
	defer srv.Close()
	go func() {
		var hdr [4]byte
		if _, err := io.ReadFull(srv, hdr[:]); err != nil {
			return
		}
		n := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
		io.ReadFull(srv, make([]byte, n))
		resp := make([]byte, 68)
		srv.Write(append([]byte{0, 0, 0, byte(len(resp))}, resp...))
	}()
	s := &smbConn{c: cli, to: 2 * time.Second}
	if err := s.negotiate(context.Background()); err != nil {
		t.Fatalf("negotiate retornou erro inesperado: %v", err)
	}
}
