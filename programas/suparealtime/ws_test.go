package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func TestReadMessageRejeitaQuadroGigante(t *testing.T) {
	// cabeçalho WS alegando length de 64 bits próximo do máximo (texto, não mascarado)
	raw := []byte{0x81, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
	w := &wsConn{r: bufio.NewReader(bytes.NewReader(raw))}
	if _, err := w.readMessage(); err == nil {
		t.Fatal("esperava erro para quadro acima do teto, veio nil")
	}
}

func TestReadMessageQuadroNormal(t *testing.T) {
	raw := []byte{0x81, 0x02, 'o', 'i'}
	w := &wsConn{r: bufio.NewReader(bytes.NewReader(raw))}
	data, err := w.readMessage()
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if string(data) != "oi" {
		t.Fatalf("esperava \"oi\", veio %q", data)
	}
}

type recConn struct {
	mu  sync.Mutex
	buf []byte
}

func (c *recConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.buf = append(c.buf, p...)
	c.mu.Unlock()
	// alarga a janela de intercalação: sem o mutex do writeFrame os dois
	// Write (cabeçalho e payload) de emissores concorrentes se misturam
	time.Sleep(time.Millisecond)
	return len(p), nil
}
func (c *recConn) snapshot() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf...)
}
func (c *recConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *recConn) Close() error                     { return nil }
func (c *recConn) LocalAddr() net.Addr              { return nil }
func (c *recConn) RemoteAddr() net.Addr             { return nil }
func (c *recConn) SetDeadline(time.Time) error      { return nil }
func (c *recConn) SetReadDeadline(time.Time) error  { return nil }
func (c *recConn) SetWriteDeadline(time.Time) error { return nil }

func TestWriteFrameConcorrenteNaoIntercala(t *testing.T) {
	rc := &recConn{}
	w := &wsConn{conn: rc}
	const N = 16
	var wg sync.WaitGroup
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := w.writeText([]byte(fmt.Sprintf("quadro-%02d!!", i))); err != nil {
				t.Errorf("writeText: %v", err)
			}
		}(i)
	}
	wg.Wait()

	stream := rc.snapshot()
	got := map[string]bool{}
	frames, pos := 0, 0
	for pos < len(stream) {
		if pos+2 > len(stream) {
			t.Fatalf("quadro truncado em %d", pos)
		}
		b1 := stream[pos+1]
		masked := b1&0x80 != 0
		n := int(b1 & 0x7f)
		if n >= 126 {
			t.Fatalf("framing corrompido (quadros intercalados): byte de tamanho %d", n)
		}
		pos += 2
		var mask [4]byte
		if masked {
			if pos+4 > len(stream) {
				t.Fatalf("máscara truncada em %d", pos)
			}
			copy(mask[:], stream[pos:pos+4])
			pos += 4
		}
		if pos+n > len(stream) {
			t.Fatalf("payload truncado em %d", pos)
		}
		data := append([]byte(nil), stream[pos:pos+n]...)
		pos += n
		if masked {
			for i := range data {
				data[i] ^= mask[i%4]
			}
		}
		got[string(data)] = true
		frames++
	}
	if frames != N {
		t.Fatalf("esperava %d quadros, decodificou %d", N, frames)
	}
	for i := 0; i < N; i++ {
		p := fmt.Sprintf("quadro-%02d!!", i)
		if !got[p] {
			t.Fatalf("payload perdido/corrompido: %q", p)
		}
	}
}
