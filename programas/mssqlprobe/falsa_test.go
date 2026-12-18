package main

import (
	"io"
	"net"
	"time"
)

type conexaoFalsa struct {
	dados []byte
	pos   int
}

func (c *conexaoFalsa) Read(p []byte) (int, error) {
	if c.pos >= len(c.dados) {
		return 0, io.EOF
	}
	n := copy(p, c.dados[c.pos:])
	c.pos += n
	return n, nil
}

func (c *conexaoFalsa) Write(p []byte) (int, error)      { return len(p), nil }
func (c *conexaoFalsa) Close() error                     { return nil }
func (c *conexaoFalsa) LocalAddr() net.Addr              { return nil }
func (c *conexaoFalsa) RemoteAddr() net.Addr             { return nil }
func (c *conexaoFalsa) SetDeadline(time.Time) error      { return nil }
func (c *conexaoFalsa) SetReadDeadline(time.Time) error  { return nil }
func (c *conexaoFalsa) SetWriteDeadline(time.Time) error { return nil }
