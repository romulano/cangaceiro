package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"net"
	"strings"
	"time"
)

const (
	capLongPassword    = 0x00000001
	capLongFlag        = 0x00000004
	capConnectWithDB   = 0x00000008
	capProtocol41      = 0x00000200
	capSSL             = 0x00000800
	capTransactions    = 0x00002000
	capSecureConn      = 0x00008000
	capPluginAuth      = 0x00080000
	capConnAttrs       = 0x00100000
	capPluginAuthLenEC = 0x00200000
)

const (
	errAccessDenied    = 1045
	errDBAccessDenied  = 1044
	errHostNotAllowed  = 1130
	errHostBlocked     = 1129
	errTooManyConns    = 1040
	errUserLimit       = 1226
	errSecureTransport = 3159
)

type mysqlConn struct {
	c   net.Conn
	br  *bufio.Reader
	seq uint8
	to  time.Duration
}

func discarMySQL(ctx context.Context, addr string, timeout time.Duration) (*mysqlConn, error) {
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return &mysqlConn{c: c, br: bufio.NewReader(c), to: timeout}, nil
}

func (m *mysqlConn) Close() {
	if m.c != nil {
		m.c.Close()
	}
}

func (m *mysqlConn) lerPacote() ([]byte, error) {
	m.c.SetDeadline(time.Now().Add(m.to))
	var cab [4]byte
	if _, err := ioReadFull(m.br, cab[:]); err != nil {
		return nil, err
	}
	n := int(cab[0]) | int(cab[1])<<8 | int(cab[2])<<16
	m.seq = cab[3] + 1
	if n < 0 || n > 16<<20 {
		return nil, fmt.Errorf("pacote MySQL com tamanho inválido: %d", n)
	}
	buf := make([]byte, n)
	if _, err := ioReadFull(m.br, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func (m *mysqlConn) escrever(p []byte) error {
	m.c.SetDeadline(time.Now().Add(m.to))
	cab := []byte{byte(len(p)), byte(len(p) >> 8), byte(len(p) >> 16), m.seq}
	m.seq++
	_, err := m.c.Write(append(cab, p...))
	return err
}

func ioReadFull(r *bufio.Reader, b []byte) (int, error) {
	lidos := 0
	for lidos < len(b) {
		n, err := r.Read(b[lidos:])
		lidos += n
		if err != nil {
			return lidos, err
		}
	}
	return lidos, nil
}

type handshake struct {
	versao string
	salt   []byte
	plugin string
	caps   uint32
}

func lerHandshake(p []byte) (*handshake, error) {
	if len(p) < 2 {
		return nil, fmt.Errorf("handshake curto")
	}
	if p[0] == 0xFF {
		codigo, msg := lerErro(p)
		return nil, &erroMySQL{codigo: codigo, msg: msg}
	}
	if p[0] != 10 {
		return nil, fmt.Errorf("protocolo %d não suportado (só o v10)", p[0])
	}
	i := 1
	fim := bytes.IndexByte(p[i:], 0)
	if fim < 0 {
		return nil, fmt.Errorf("handshake sem versão")
	}
	h := &handshake{versao: string(p[i : i+fim])}
	i += fim + 1
	if len(p) < i+8+4 {
		return nil, fmt.Errorf("handshake truncado")
	}
	i += 4
	h.salt = append(h.salt, p[i:i+8]...)
	i += 8
	i++
	if len(p) >= i+2 {
		h.caps = uint32(binary.LittleEndian.Uint16(p[i:]))
		i += 2
	}
	if len(p) > i {
		i++
		if len(p) >= i+2 {
			i += 2
		}
		if len(p) >= i+2 {
			h.caps |= uint32(binary.LittleEndian.Uint16(p[i:])) << 16
			i += 2
		}
		tamAuth := 0
		if len(p) > i {
			tamAuth = int(p[i])
			i++
		}
		i += 10
		if h.caps&capSecureConn != 0 && len(p) > i {
			n := tamAuth - 8
			if n < 13 {
				n = 13
			}
			if i+n > len(p) {
				n = len(p) - i
			}
			parte := p[i : i+n]
			parte = bytes.TrimRight(parte, "\x00")
			h.salt = append(h.salt, parte...)
			i += n
		}
		if h.caps&capPluginAuth != 0 && len(p) > i {
			nome := p[i:]
			if j := bytes.IndexByte(nome, 0); j >= 0 {
				nome = nome[:j]
			}
			h.plugin = string(nome)
		}
	}
	if h.plugin == "" {
		h.plugin = "mysql_native_password"
	}
	return h, nil
}

type erroMySQL struct {
	codigo int
	msg    string
}

func (e *erroMySQL) Error() string { return fmt.Sprintf("ERR %d: %s", e.codigo, e.msg) }

func lerErro(p []byte) (int, string) {
	if len(p) < 3 {
		return 0, "erro sem corpo"
	}
	codigo := int(binary.LittleEndian.Uint16(p[1:3]))
	msg := p[3:]
	if len(msg) > 6 && msg[0] == '#' {
		msg = msg[6:]
	}
	return codigo, strings.TrimSpace(string(msg))
}

func nativa(senha string, salt []byte) []byte {
	if senha == "" {
		return nil
	}
	h1 := sha1.Sum([]byte(senha))
	h2 := sha1.Sum(h1[:])
	h := sha1.New()
	h.Write(salt)
	h.Write(h2[:])
	scramble := h.Sum(nil)
	out := make([]byte, len(scramble))
	for i := range scramble {
		out[i] = h1[i] ^ scramble[i]
	}
	return out
}

func sha2Scramble(senha string, salt []byte) []byte {
	if senha == "" {
		return nil
	}
	h1 := sha256.Sum256([]byte(senha))
	h2 := sha256.Sum256(h1[:])
	h := sha256.New()
	h.Write(h2[:])
	h.Write(salt)
	h3 := h.Sum(nil)
	out := make([]byte, len(h1))
	for i := range h1 {
		out[i] = h1[i] ^ h3[i]
	}
	return out
}

func senhaCifrada(senha string, salt []byte, pubPEM []byte) ([]byte, error) {
	bloco, _ := pem.Decode(pubPEM)
	if bloco == nil {
		return nil, fmt.Errorf("chave pública do servidor não é PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(bloco.Bytes)
	if err != nil {
		return nil, err
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("chave pública não é RSA")
	}
	texto := append([]byte(senha), 0)
	mascara := make([]byte, len(texto))
	for i := range texto {
		mascara[i] = texto[i] ^ salt[i%len(salt)]
	}
	return rsa.EncryptOAEP(sha1.New(), rand.Reader, rsaPub, mascara, nil)
}

func respostaAuth(plugin, senha string, salt []byte) []byte {
	switch plugin {
	case "caching_sha2_password":
		return sha2Scramble(senha, salt)
	case "sha256_password":
		if senha == "" {
			return nil
		}
		return []byte{1}
	default:
		return nativa(senha, salt)
	}
}

type mysqlProto struct {
	addr    string
	timeout time.Duration
	usarTLS bool

	Versao   string
	Plugin   string
	Bloqueou string
}

func (p *mysqlProto) Preparar(ctx context.Context) (string, error) {
	c, err := discarMySQL(ctx, p.addr, p.timeout)
	if err != nil {
		return "", err
	}
	defer c.Close()
	pk, err := c.lerPacote()
	if err != nil {
		return "", err
	}
	h, err := lerHandshake(pk)
	if err != nil {
		return "", err
	}
	p.Versao, p.Plugin = h.versao, h.plugin
	return fmt.Sprintf("MySQL/MariaDB %s (plugin de autenticação: %s)", h.versao, h.plugin), nil
}

func (p *mysqlProto) Tentar(ctx context.Context, usuario, senha string) (veredito, string, error) {
	c, err := discarMySQL(ctx, p.addr, p.timeout)
	if err != nil {
		return vIndefinido, "", err
	}
	defer c.Close()
	return p.autenticar(ctx, c, usuario, senha)
}

func (p *mysqlProto) autenticar(ctx context.Context, c *mysqlConn, usuario, senha string) (veredito, string, error) {
	pk, err := c.lerPacote()
	if err != nil {
		return vIndefinido, "", err
	}
	h, err := lerHandshake(pk)
	if err != nil {
		if e, ok := err.(*erroMySQL); ok {
			return classificarErro(e)
		}
		return vIndefinido, "", err
	}

	caps := uint32(capLongPassword | capLongFlag | capProtocol41 | capTransactions |
		capSecureConn | capPluginAuth)
	if p.usarTLS && h.caps&capSSL != 0 {
		req := make([]byte, 32)
		binary.LittleEndian.PutUint32(req[0:], caps|capSSL)
		binary.LittleEndian.PutUint32(req[4:], 16<<20)
		req[8] = 0x21
		if err := c.escrever(req); err != nil {
			return vIndefinido, "", err
		}
		tc := tls.Client(c.c, &tls.Config{InsecureSkipVerify: true})
		if err := tc.HandshakeContext(ctx); err != nil {
			return vIndefinido, "", err
		}
		c.c = tc
		c.br = bufio.NewReader(tc)
		caps |= capSSL
	}

	auth := respostaAuth(h.plugin, senha, h.salt)
	buf := &bytes.Buffer{}
	var cab [4]byte
	binary.LittleEndian.PutUint32(cab[:], caps)
	buf.Write(cab[:])
	binary.LittleEndian.PutUint32(cab[:], 16<<20)
	buf.Write(cab[:])
	buf.WriteByte(0x21)
	buf.Write(make([]byte, 23))
	buf.WriteString(usuario)
	buf.WriteByte(0)
	buf.WriteByte(byte(len(auth)))
	buf.Write(auth)
	buf.WriteString(h.plugin)
	buf.WriteByte(0)
	if err := c.escrever(buf.Bytes()); err != nil {
		return vIndefinido, "", err
	}
	return p.lerVeredito(ctx, c, senha, h.salt)
}

func (p *mysqlProto) lerVeredito(ctx context.Context, c *mysqlConn, senha string, salt []byte) (veredito, string, error) {
	for volta := 0; volta < 6; volta++ {
		pk, err := c.lerPacote()
		if err != nil {
			return vIndefinido, "", err
		}
		if len(pk) == 0 {
			return vIndefinido, "", fmt.Errorf("pacote vazio")
		}
		switch pk[0] {
		case 0x00:
			return vAceito, "OK: autenticado", nil
		case 0xFF:
			codigo, msg := lerErro(pk)
			return classificarErro(&erroMySQL{codigo: codigo, msg: msg})
		case 0xFE:
			corpo := pk[1:]
			nome := corpo
			if j := bytes.IndexByte(corpo, 0); j >= 0 {
				nome = corpo[:j]
				corpo = corpo[j+1:]
			} else {
				corpo = nil
			}
			novoSalt := bytes.TrimRight(corpo, "\x00")
			if len(novoSalt) > 0 {
				salt = novoSalt
			}
			if err := c.escrever(respostaAuth(string(nome), senha, salt)); err != nil {
				return vIndefinido, "", err
			}
		case 0x01:
			if len(pk) < 2 {
				return vIndefinido, "", fmt.Errorf("AuthMoreData vazio")
			}
			switch pk[1] {
			case 0x03:
				continue
			case 0x04:
				if senha == "" {
					if err := c.escrever([]byte{0}); err != nil {
						return vIndefinido, "", err
					}
					continue
				}
				if err := c.escrever([]byte{2}); err != nil {
					return vIndefinido, "", err
				}
				chave, err := c.lerPacote()
				if err != nil {
					return vIndefinido, "", err
				}
				if len(chave) < 2 || chave[0] != 0x01 {
					return vIndefinido, "", fmt.Errorf("resposta inesperada à chave pública")
				}
				cif, err := senhaCifrada(senha, salt, chave[1:])
				if err != nil {
					return vIndefinido, "", err
				}
				if err := c.escrever(cif); err != nil {
					return vIndefinido, "", err
				}
			default:
				cif, err := senhaCifrada(senha, salt, pk[1:])
				if err != nil {
					return vIndefinido, "", err
				}
				if err := c.escrever(cif); err != nil {
					return vIndefinido, "", err
				}
			}
		default:
			return vIndefinido, "", fmt.Errorf("pacote inesperado 0x%02x na autenticação", pk[0])
		}
	}
	return vIndefinido, "", fmt.Errorf("autenticação não terminou em 6 trocas")
}

func classificarErro(e *erroMySQL) (veredito, string, error) {
	switch e.codigo {
	case errAccessDenied:
		return vRecusado, e.Error(), nil
	case errDBAccessDenied:
		return vAceito, e.Error(), nil
	case errHostNotAllowed, errHostBlocked, errTooManyConns, errUserLimit:
		return vBloqueado, e.Error(), nil
	case errSecureTransport:
		return vBloqueado, e.Error() + " (repita com -tls)", nil
	}
	return vIndefinido, e.Error(), e
}

func (m *mysqlConn) consulta(q string) ([][]string, error) {
	m.seq = 0
	if err := m.escrever(append([]byte{0x03}, q...)); err != nil {
		return nil, err
	}
	pk, err := m.lerPacote()
	if err != nil {
		return nil, err
	}
	if len(pk) == 0 {
		return nil, fmt.Errorf("resposta vazia")
	}
	if pk[0] == 0xFF {
		c, msg := lerErro(pk)
		return nil, &erroMySQL{codigo: c, msg: msg}
	}
	if pk[0] == 0x00 {
		return nil, nil
	}
	colunas, _, err := lerLenEnc(pk)
	if err != nil {
		return nil, err
	}
	for i := uint64(0); i < colunas; i++ {
		if _, err := m.lerPacote(); err != nil {
			return nil, err
		}
	}
	if pk, err := m.lerPacote(); err != nil {
		return nil, err
	} else if len(pk) > 0 && pk[0] == 0xFF {
		c, msg := lerErro(pk)
		return nil, &erroMySQL{codigo: c, msg: msg}
	}
	var linhas [][]string
	for len(linhas) < 500 {
		pk, err := m.lerPacote()
		if err != nil {
			return linhas, err
		}
		if len(pk) == 0 {
			break
		}
		if pk[0] == 0xFE && len(pk) < 9 {
			break
		}
		if pk[0] == 0xFF {
			c, msg := lerErro(pk)
			return linhas, &erroMySQL{codigo: c, msg: msg}
		}
		var campos []string
		resto := pk
		for len(resto) > 0 {
			if resto[0] == 0xFB {
				campos = append(campos, "NULL")
				resto = resto[1:]
				continue
			}
			n, usado, err := lerLenEnc(resto)
			if err != nil || int(n) > len(resto)-usado {
				break
			}
			campos = append(campos, string(resto[usado:usado+int(n)]))
			resto = resto[usado+int(n):]
		}
		linhas = append(linhas, campos)
	}
	return linhas, nil
}

func lerLenEnc(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, fmt.Errorf("length-encoded vazio")
	}
	switch {
	case b[0] < 0xFB:
		return uint64(b[0]), 1, nil
	case b[0] == 0xFC && len(b) >= 3:
		return uint64(binary.LittleEndian.Uint16(b[1:])), 3, nil
	case b[0] == 0xFD && len(b) >= 4:
		return uint64(b[1]) | uint64(b[2])<<8 | uint64(b[3])<<16, 4, nil
	case b[0] == 0xFE && len(b) >= 9:
		return binary.LittleEndian.Uint64(b[1:]), 9, nil
	}
	return 0, 0, fmt.Errorf("length-encoded inválido: 0x%02x", b[0])
}

func (p *mysqlProto) sessao(ctx context.Context, usuario, senha string) (*mysqlConn, error) {
	c, err := discarMySQL(ctx, p.addr, p.timeout)
	if err != nil {
		return nil, err
	}
	v, det, err := p.autenticar(ctx, c, usuario, senha)
	if err != nil || v != vAceito {
		c.Close()
		return nil, fmt.Errorf("login não repetiu: %s %v", det, err)
	}
	return c, nil
}
