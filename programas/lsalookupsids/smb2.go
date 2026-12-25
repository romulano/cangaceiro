package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
	"unicode/utf16"
)

var le = binary.LittleEndian

const (
	cmdNegotiate    = 0
	cmdSessionSetup = 1
	cmdTreeConnect  = 3
	cmdCreate       = 5
	cmdRead         = 8
	cmdWrite        = 9

	smbHeaderLen = 64
	pipeReadSize = 65536
)

// ntStatus representa um NTSTATUS de erro.
type ntStatus uint32

const (
	stSuccess        ntStatus = 0
	stPending        ntStatus = 0x00000103
	stSomeNotMapped  ntStatus = 0x00000107
	stBufferOverflow ntStatus = 0x80000005
	stMoreProcessing ntStatus = 0xC0000016
	stAccessDenied   ntStatus = 0xC0000022
	stNoneMapped     ntStatus = 0xC0000073
)

var statusNames = map[ntStatus]string{
	stPending:        "STATUS_PENDING",
	stSomeNotMapped:  "STATUS_SOME_NOT_MAPPED",
	stBufferOverflow: "STATUS_BUFFER_OVERFLOW",
	stMoreProcessing: "STATUS_MORE_PROCESSING_REQUIRED",
	stAccessDenied:   "STATUS_ACCESS_DENIED (o alvo provavelmente restringe sessão nula)",
	stNoneMapped:     "STATUS_NONE_MAPPED",
	0xC0000008:       "STATUS_INVALID_HANDLE",
	0xC000000D:       "STATUS_INVALID_PARAMETER",
	0xC0000034:       "STATUS_OBJECT_NAME_NOT_FOUND",
	0xC000006D:       "STATUS_LOGON_FAILURE (sessão nula recusada)",
	0xC000006E:       "STATUS_ACCOUNT_RESTRICTION",
	0xC0000072:       "STATUS_ACCOUNT_DISABLED",
	0xC000009A:       "STATUS_INSUFFICIENT_RESOURCES",
	0xC00000AC:       "STATUS_PIPE_NOT_AVAILABLE",
	0xC00000B0:       "STATUS_PIPE_DISCONNECTED",
	0xC00000BB:       "STATUS_NOT_SUPPORTED",
	0xC00000CC:       "STATUS_BAD_NETWORK_NAME",
	0xC000014B:       "STATUS_PIPE_BROKEN",
	0xC000015B:       "STATUS_LOGON_TYPE_NOT_GRANTED",
	0xC0000203:       "STATUS_USER_SESSION_DELETED",
}

func (s ntStatus) Error() string {
	if n, ok := statusNames[s]; ok {
		return fmt.Sprintf("NTSTATUS 0x%08X %s", uint32(s), n)
	}
	return fmt.Sprintf("NTSTATUS 0x%08X", uint32(s))
}

// writer monta estruturas little-endian.
type writer struct{ b []byte }

func (w *writer) u8(v uint8)   { w.b = append(w.b, v) }
func (w *writer) u16(v uint16) { w.b = le.AppendUint16(w.b, v) }
func (w *writer) u32(v uint32) { w.b = le.AppendUint32(w.b, v) }
func (w *writer) u64(v uint64) { w.b = le.AppendUint64(w.b, v) }
func (w *writer) raw(p []byte) { w.b = append(w.b, p...) }
func (w *writer) zero(n int)   { w.b = append(w.b, make([]byte, n)...) }

func utf16le(s string) []byte {
	var w writer
	for _, u := range utf16.Encode([]rune(s)) {
		w.u16(u)
	}
	return w.b
}

type smbClient struct {
	conn      net.Conn
	timeout   time.Duration
	msgID     uint64
	sessionID uint64
	treeID    uint32
	dialect   uint16
	readSize  uint32
	fileID    [16]byte
}

// do envia um comando e devolve a mensagem final (cabeçalho incluso) e seu status.
func (c *smbClient) do(cmd uint16, body []byte) ([]byte, ntStatus, error) {
	id := c.msgID
	c.msgID++
	var charge uint16
	if c.dialect > 0x0202 {
		charge = 1
	}
	var w writer
	w.raw([]byte{0, 0, 0, 0}) // transporte direto TCP: tamanho preenchido abaixo
	w.raw([]byte{0xFE, 'S', 'M', 'B'})
	w.u16(smbHeaderLen)
	w.u16(charge)
	w.u32(0)
	w.u16(cmd)
	w.u16(31) // créditos pedidos
	w.u32(0)
	w.u32(0)
	w.u64(id)
	w.u32(0)
	w.u32(c.treeID)
	w.u64(c.sessionID)
	w.zero(16)
	w.raw(body)
	binary.BigEndian.PutUint32(w.b, uint32(len(w.b)-4))

	if err := c.conn.SetDeadline(time.Now().Add(c.timeout)); err != nil {
		return nil, 0, err
	}
	if _, err := c.conn.Write(w.b); err != nil {
		return nil, 0, err
	}
	for {
		msg, err := c.readFrame()
		if err != nil {
			return nil, 0, err
		}
		if len(msg) >= 4 && msg[0] == 0xFF {
			return nil, 0, errors.New("o servidor respondeu em SMB1; esta ferramenta requer SMB2")
		}
		if len(msg) < smbHeaderLen || !bytes.Equal(msg[:4], []byte{0xFE, 'S', 'M', 'B'}) {
			return nil, 0, errors.New("resposta não é uma mensagem SMB2 válida")
		}
		if le.Uint64(msg[24:]) != id {
			continue // notificação não solicitada
		}
		st := ntStatus(le.Uint32(msg[8:]))
		if st == stPending {
			continue // resposta provisória; a definitiva vem depois
		}
		if le.Uint16(msg[12:]) != cmd {
			return nil, 0, errors.New("comando inesperado na resposta SMB2")
		}
		return msg, st, nil
	}
}

func (c *smbClient) readFrame() ([]byte, error) {
	for {
		var h [4]byte
		if _, err := io.ReadFull(c.conn, h[:]); err != nil {
			return nil, err
		}
		n := int(h[1])<<16 | int(h[2])<<8 | int(h[3])
		if h[0] == 0x85 && n == 0 {
			continue // keepalive NetBIOS
		}
		if h[0] != 0 {
			return nil, errors.New("enquadramento inválido: a porta não parece ser SMB")
		}
		msg := make([]byte, n)
		_, err := io.ReadFull(c.conn, msg)
		return msg, err
	}
}

// expect executa o comando exigindo sucesso e um corpo de tamanho mínimo.
func (c *smbClient) expect(cmd uint16, body []byte, minBody int) ([]byte, error) {
	msg, st, err := c.do(cmd, body)
	if err != nil {
		return nil, err
	}
	if st != stSuccess {
		return nil, st
	}
	if len(msg) < smbHeaderLen+minBody {
		return nil, errors.New("resposta SMB2 truncada")
	}
	return msg, nil
}

func (c *smbClient) negotiate() (string, error) {
	// 3.1.1 fica de fora: exigiria contextos de negociação e hash de pré-autenticação.
	dialects := []uint16{0x0202, 0x0210, 0x0300, 0x0302}
	var guid [16]byte
	if _, err := rand.Read(guid[:]); err != nil {
		return "", err
	}
	var w writer
	w.u16(36)
	w.u16(uint16(len(dialects)))
	w.u16(1) // assinatura habilitada, não exigida
	w.u16(0)
	w.u32(0)
	w.raw(guid[:])
	w.u64(0)
	for _, d := range dialects {
		w.u16(d)
	}
	msg, err := c.expect(cmdNegotiate, w.b, 64)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return "", errors.New("conexão encerrada na negociação (alvo só com SMB1, só com SMB 3.1.1, ou filtrado)")
		}
		return "", err
	}
	b := msg[smbHeaderLen:]
	c.dialect = le.Uint16(b[4:])
	supported := false
	for _, d := range dialects {
		supported = supported || d == c.dialect
	}
	if !supported {
		return "", fmt.Errorf("dialeto inesperado 0x%04x", c.dialect)
	}
	c.readSize = min(le.Uint32(b[32:]), pipeReadSize)
	if c.readSize == 0 {
		return "", errors.New("servidor anunciou MaxReadSize zero")
	}
	signing := "não exigida"
	if le.Uint16(b[2:])&2 != 0 {
		signing = "exigida"
	}
	return fmt.Sprintf("SMB %d.%d.%d, assinatura %s", c.dialect>>8, (c.dialect>>4)&0xF, c.dialect&0xF, signing), nil
}

func sessionSetupBody(token []byte) []byte {
	var w writer
	w.u16(25)
	w.u8(0)
	w.u8(1)
	w.u32(0)
	w.u32(0)
	w.u16(smbHeaderLen + 24)
	w.u16(uint16(len(token)))
	w.u64(0)
	w.raw(token)
	return w.b
}

func (c *smbClient) sessionSetup() (string, error) {
	msg, st, err := c.do(cmdSessionSetup, sessionSetupBody(spnegoInit(ntlmNegotiate())))
	if err != nil {
		return "", err
	}
	if st != stMoreProcessing {
		if st == stSuccess {
			return "", errors.New("servidor concluiu a sessão sem enviar o desafio NTLM")
		}
		return "", st
	}
	if len(msg) < smbHeaderLen+8 {
		return "", errors.New("resposta SMB2 truncada")
	}
	b := msg[smbHeaderLen:]
	blob, err := section(msg, uint64(le.Uint16(b[4:])), uint64(le.Uint16(b[6:])))
	if err != nil {
		return "", err
	}
	i := bytes.Index(blob, ntlmSignature)
	if i < 0 || len(blob)-i < 32 || le.Uint32(blob[i+8:]) != 2 {
		return "", errors.New("desafio NTLM ausente ou inválido")
	}
	serverFlags := le.Uint32(blob[i+20:])
	c.sessionID = le.Uint64(msg[40:])

	msg, err = c.expect(cmdSessionSetup, sessionSetupBody(spnegoResp(ntlmAnonymous(serverFlags))), 8)
	if err != nil {
		return "", err
	}
	flags := le.Uint16(msg[smbHeaderLen+2:])
	switch {
	case flags&4 != 0:
		return "", errors.New("o servidor exige criptografia SMB, incompatível com sessão nula")
	case flags&2 != 0:
		return "sessão nula aceita", nil
	case flags&1 != 0:
		return "sessão aceita como guest", nil
	}
	return "sessão anônima aceita", nil
}

func (c *smbClient) treeConnect(host string) error {
	path := utf16le("\\\\" + host + "\\IPC$")
	var w writer
	w.u16(9)
	w.u16(0)
	w.u16(smbHeaderLen + 8)
	w.u16(uint16(len(path)))
	w.raw(path)
	msg, err := c.expect(cmdTreeConnect, w.b, 16)
	if err != nil {
		return err
	}
	c.treeID = le.Uint32(msg[36:])
	return nil
}

func (c *smbClient) openPipe(name string) error {
	n := utf16le(name)
	var w writer
	w.u16(57)
	w.u8(0)
	w.u8(0)
	w.u32(2) // impersonation
	w.u64(0)
	w.u64(0)
	w.u32(0x0012019F) // leitura e escrita no pipe
	w.u32(0)
	w.u32(3) // compartilha leitura e escrita
	w.u32(1) // FILE_OPEN: só abre se existir
	w.u32(0)
	w.u16(smbHeaderLen + 56)
	w.u16(uint16(len(n)))
	w.u32(0)
	w.u32(0)
	w.raw(n)
	msg, err := c.expect(cmdCreate, w.b, 88)
	if err != nil {
		return err
	}
	copy(c.fileID[:], msg[smbHeaderLen+64:])
	return nil
}

func (c *smbClient) writePipe(data []byte) error {
	var w writer
	w.u16(49)
	w.u16(smbHeaderLen + 48)
	w.u32(uint32(len(data)))
	w.u64(0)
	w.raw(c.fileID[:])
	w.u32(0)
	w.u32(0)
	w.u16(0)
	w.u16(0)
	w.u32(0)
	w.raw(data)
	msg, err := c.expect(cmdWrite, w.b, 16)
	if err != nil {
		return err
	}
	if n := le.Uint32(msg[smbHeaderLen+4:]); n != uint32(len(data)) {
		return fmt.Errorf("escrita parcial no pipe: %d de %d bytes", n, len(data))
	}
	return nil
}

func (c *smbClient) readPipe() ([]byte, error) {
	var w writer
	w.u16(49)
	w.u8(0)
	w.u8(0)
	w.u32(c.readSize)
	w.u64(0)
	w.raw(c.fileID[:])
	w.u32(0)
	w.u32(0)
	w.u32(0)
	w.u16(0)
	w.u16(0)
	w.u8(0)
	msg, st, err := c.do(cmdRead, w.b)
	if err != nil {
		return nil, err
	}
	// BUFFER_OVERFLOW só indica que ainda há dados na mensagem do pipe.
	if st != stSuccess && st != stBufferOverflow {
		return nil, st
	}
	if len(msg) < smbHeaderLen+16 {
		return nil, errors.New("resposta SMB2 truncada")
	}
	b := msg[smbHeaderLen:]
	data, err := section(msg, uint64(b[2]), uint64(le.Uint32(b[4:])))
	if err == nil && len(data) == 0 {
		err = errors.New("leitura vazia no pipe")
	}
	return data, err
}

func section(msg []byte, off, n uint64) ([]byte, error) {
	if off+n > uint64(len(msg)) {
		return nil, errors.New("deslocamento inválido na resposta SMB2")
	}
	return msg[off : off+n], nil
}

// ---- NTLMSSP anônimo e SPNEGO ----

var (
	ntlmSignature = []byte("NTLMSSP\x00")
	oidSPNEGO     = []byte{0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	oidNTLMSSP    = []byte{0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
)

// UNICODE | REQUEST_TARGET | NTLM | ALWAYS_SIGN | EXTENDED_SESSIONSECURITY | 128 | 56
const ntlmFlags = 0x00000001 | 0x00000004 | 0x00000200 | 0x00008000 | 0x00080000 | 0x20000000 | 0x80000000

func ntlmNegotiate() []byte {
	var w writer
	w.raw(ntlmSignature)
	w.u32(1)
	w.u32(ntlmFlags)
	w.zero(16) // domínio e estação vazios
	return w.b
}

// ntlmAnonymous monta o AUTHENTICATE anônimo: usuário e resposta NT vazios, LM = um byte zero.
func ntlmAnonymous(serverFlags uint32) []byte {
	const headerLen = 64
	var w writer
	w.raw(ntlmSignature)
	w.u32(3)
	field := func(n uint16, off uint32) {
		w.u16(n)
		w.u16(n)
		w.u32(off)
	}
	field(1, headerLen) // resposta LM
	for i := 0; i < 5; i++ {
		field(0, headerLen+1) // NT, domínio, usuário, estação, chave de sessão
	}
	w.u32(ntlmFlags&serverFlags | 0x00000800) // NEGOTIATE_ANONYMOUS
	w.u8(0)
	return w.b
}

func der(tag byte, parts ...[]byte) []byte {
	body := bytes.Join(parts, nil)
	n := len(body)
	out := []byte{tag}
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, body...)
}

func spnegoInit(token []byte) []byte {
	mechs := der(0xa0, der(0x30, der(0x06, oidNTLMSSP)))
	mechToken := der(0xa2, der(0x04, token))
	return der(0x60, der(0x06, oidSPNEGO), der(0xa0, der(0x30, mechs, mechToken)))
}

func spnegoResp(token []byte) []byte {
	return der(0xa1, der(0x30, der(0xa2, der(0x04, token))))
}
