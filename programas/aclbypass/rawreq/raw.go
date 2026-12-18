package rawreq

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const VersaoPadrao = "HTTP/1.1"

const tetoCabecalho = 256 << 10

type Cabecalho struct{ K, V string }

type Pedido struct {
	Metodo    string
	AlvoCru   string
	Versao    string
	Host      string
	SemHost   bool
	Cabec     []Cabecalho
	Corpo     []byte
	SemFechar bool
}

func (p *Pedido) Add(k, v string) { p.Cabec = append(p.Cabec, Cabecalho{k, v}) }

func (p *Pedido) Get(k string) string {
	for _, h := range p.Cabec {
		if strings.EqualFold(h.K, k) {
			return h.V
		}
	}
	return ""
}

func (p Pedido) versao() string {
	if p.Versao == "" {
		return VersaoPadrao
	}
	return p.Versao
}

func (p Pedido) LinhaCru() string {
	return p.Metodo + " " + p.AlvoCru + " " + p.versao()
}

func precisaContentLength(metodo string) bool {
	switch strings.ToUpper(metodo) {
	case "POST", "PUT", "PATCH", "PROPFIND", "MKCOL":
		return true
	}
	return false
}

func (p Pedido) Bytes() []byte {
	var b bytes.Buffer
	b.WriteString(p.LinhaCru())
	b.WriteString("\r\n")
	if !p.SemHost && p.Host != "" {
		b.WriteString("Host: " + p.Host + "\r\n")
	}
	for _, h := range p.Cabec {
		b.WriteString(h.K + ": " + h.V + "\r\n")
	}
	if len(p.Corpo) > 0 || precisaContentLength(p.Metodo) {
		b.WriteString("Content-Length: " + strconv.Itoa(len(p.Corpo)) + "\r\n")
	}
	if !p.SemFechar {
		b.WriteString("Connection: close\r\n")
	}
	b.WriteString("\r\n")
	b.Write(p.Corpo)
	return b.Bytes()
}

type Resposta struct {
	Proto    string
	Status   int
	Motivo   string
	Cabec    []Cabecalho
	Corpo    []byte
	Bytes    int
	Truncado bool
	SemCorpo bool
	Curto    bool
	Ms       int
	ReqCru   []byte
	ResCru   []byte
}

func (r *Resposta) Get(k string) string {
	for _, h := range r.Cabec {
		if strings.EqualFold(h.K, k) {
			return h.V
		}
	}
	return ""
}

func (r *Resposta) ContentLength() int {
	v := r.Get("Content-Length")
	if v == "" {
		return -1
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 {
		return -1
	}
	return n
}

type Cliente struct {
	Timeout  time.Duration
	Inseguro bool
	MaxCorpo int
}

var ErrALPN = errors.New("o alvo não negociou http/1.1 no ALPN (só h2): sem request-line não há o que deformar")

func (c *Cliente) timeout() time.Duration {
	if c.Timeout <= 0 {
		return 8 * time.Second
	}
	return c.Timeout
}

func (c *Cliente) maxCorpo() int {
	if c.MaxCorpo <= 0 {
		return 512 << 10
	}
	return c.MaxCorpo
}

func (c *Cliente) Discar(ctx context.Context, endereco string, usarTLS bool, serverName string) (net.Conn, error) {
	d := net.Dialer{Timeout: c.timeout()}
	conn, err := d.DialContext(ctx, "tcp", endereco)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
	}
	if !usarTLS {
		return conn, nil
	}
	tc := tls.Client(conn, &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: c.Inseguro,
		NextProtos:         []string{"http/1.1"},
	})
	_ = tc.SetDeadline(time.Now().Add(c.timeout()))
	if err := tc.HandshakeContext(ctx); err != nil {
		conn.Close()
		if strings.Contains(err.Error(), "no application protocol") {
			return nil, ErrALPN
		}
		return nil, err
	}
	if p := tc.ConnectionState().NegotiatedProtocol; p != "" && p != "http/1.1" {
		conn.Close()
		return nil, ErrALPN
	}
	_ = tc.SetDeadline(time.Time{})
	return tc, nil
}

func (c *Cliente) ALPNOferecido(ctx context.Context, endereco, serverName string) (string, error) {
	d := net.Dialer{Timeout: c.timeout()}
	conn, err := d.DialContext(ctx, "tcp", endereco)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	tc := tls.Client(conn, &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: c.Inseguro,
		NextProtos:         []string{"h2", "http/1.1"},
	})
	_ = tc.SetDeadline(time.Now().Add(c.timeout()))
	if err := tc.HandshakeContext(ctx); err != nil {
		return "", err
	}
	return tc.ConnectionState().NegotiatedProtocol, nil
}

func (c *Cliente) Fazer(ctx context.Context, endereco string, usarTLS bool, serverName string, p Pedido) (*Resposta, error) {
	conn, err := c.Discar(ctx, endereco, usarTLS, serverName)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	fim := make(chan struct{})
	defer close(fim)
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-fim:
		}
	}()

	cru := p.Bytes()
	t0 := time.Now()
	_ = conn.SetDeadline(time.Now().Add(c.timeout()))
	if _, err := conn.Write(cru); err != nil {
		return nil, err
	}
	r, err := LerResposta(bufio.NewReader(conn), p.Metodo, c.maxCorpo())
	if err != nil {
		return nil, err
	}
	r.Ms = int(time.Since(t0).Milliseconds())
	r.ReqCru = cru
	return r, nil
}

func LerResposta(br *bufio.Reader, metodo string, maxCorpo int) (*Resposta, error) {
	var cabecCru bytes.Buffer
	r := &Resposta{}
	for {
		linha, err := lerLinha(br, &cabecCru)
		if err != nil {
			return nil, fmt.Errorf("linha de status: %w", err)
		}
		proto, resto, ok := strings.Cut(strings.TrimRight(linha, "\r\n"), " ")
		if !ok || !strings.HasPrefix(proto, "HTTP/") {
			return nil, fmt.Errorf("linha de status inválida: %q", strings.TrimRight(linha, "\r\n"))
		}
		codigo, motivo, _ := strings.Cut(resto, " ")
		n, err := strconv.Atoi(strings.TrimSpace(codigo))
		if err != nil {
			return nil, fmt.Errorf("status não numérico: %q", codigo)
		}
		r.Proto, r.Status, r.Motivo = proto, n, strings.TrimSpace(motivo)
		r.Cabec = r.Cabec[:0]
		if err := lerCabecalhos(br, r, &cabecCru); err != nil {
			return nil, err
		}
		if n >= 100 && n < 200 && n != 101 {
			continue
		}
		break
	}
	r.ResCru = cabecCru.Bytes()

	if strings.EqualFold(metodo, "HEAD") || r.Status == 204 || r.Status == 304 ||
		(r.Status >= 100 && r.Status < 200) {
		r.SemCorpo = true
		return r, nil
	}

	te := strings.ToLower(r.Get("Transfer-Encoding"))
	switch {
	case strings.Contains(te, "chunked"):
		if err := lerChunked(br, r, maxCorpo); err != nil {
			return r, nil
		}
	case r.ContentLength() >= 0:
		lerExato(br, r, r.ContentLength(), maxCorpo)
	default:
		lerAteFechar(br, r, maxCorpo)
	}
	return r, nil
}

func lerLinha(br *bufio.Reader, cru *bytes.Buffer) (string, error) {
	if cru.Len() > tetoCabecalho {
		return "", errors.New("cabeçalho de resposta grande demais")
	}
	s, err := br.ReadString('\n')
	cru.WriteString(s)
	if err != nil {
		if s == "" {
			return "", err
		}
		return s, nil
	}
	return s, nil
}

func lerCabecalhos(br *bufio.Reader, r *Resposta, cru *bytes.Buffer) error {
	for {
		linha, err := lerLinha(br, cru)
		if err != nil {
			return fmt.Errorf("cabeçalhos: %w", err)
		}
		l := strings.TrimRight(linha, "\r\n")
		if l == "" {
			return nil
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		r.Cabec = append(r.Cabec, Cabecalho{strings.TrimSpace(k), strings.TrimSpace(v)})
	}
}

func guardar(r *Resposta, b []byte, maxCorpo int) {
	r.Bytes += len(b)
	if falta := maxCorpo - len(r.Corpo); falta > 0 {
		if len(b) > falta {
			b = b[:falta]
			r.Truncado = true
		}
		r.Corpo = append(r.Corpo, b...)
	} else if len(b) > 0 {
		r.Truncado = true
	}
}

func lerExato(br *bufio.Reader, r *Resposta, n, maxCorpo int) {
	buf := make([]byte, 32<<10)
	restam := n
	for restam > 0 {
		p := buf
		if restam < len(p) {
			p = p[:restam]
		}
		lido, err := br.Read(p)
		if lido > 0 {
			guardar(r, p[:lido], maxCorpo)
			restam -= lido
		}
		if err != nil {
			r.Curto = true
			return
		}
	}
}

func lerAteFechar(br *bufio.Reader, r *Resposta, maxCorpo int) {
	buf := make([]byte, 32<<10)
	for {
		lido, err := br.Read(buf)
		if lido > 0 {
			guardar(r, buf[:lido], maxCorpo)
		}
		if err != nil {
			return
		}
	}
}

func lerChunked(br *bufio.Reader, r *Resposta, maxCorpo int) error {
	var lixo bytes.Buffer
	for {
		linha, err := br.ReadString('\n')
		if err != nil {
			r.Curto = true
			return err
		}
		tam := strings.TrimSpace(linha)
		if i := strings.IndexByte(tam, ';'); i >= 0 {
			tam = tam[:i]
		}
		n, err := strconv.ParseInt(strings.TrimSpace(tam), 16, 64)
		if err != nil || n < 0 {
			r.Curto = true
			return fmt.Errorf("tamanho de chunk inválido: %q", tam)
		}
		if n == 0 {
			for {
				l, err := br.ReadString('\n')
				if err != nil || strings.TrimRight(l, "\r\n") == "" {
					return nil
				}
				lixo.WriteString(l)
			}
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(br, p); err != nil {
			guardar(r, p, maxCorpo)
			r.Curto = true
			return err
		}
		guardar(r, p, maxCorpo)
		if _, err := br.Discard(2); err != nil {
			r.Curto = true
			return err
		}
	}
}
