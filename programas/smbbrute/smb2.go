package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

const (
	smb2Negotiate    = 0x0000
	smb2SessionSetup = 0x0001
)

const (
	statusSuccess         = 0x00000000
	statusMoreProcessing  = 0xC0000016
	statusLogonFailure    = 0xC000006D
	statusAccountDisabled = 0xC0000072
	statusPasswordExpired = 0xC0000071
	statusAccountLocked   = 0xC0000234
	statusAccessDenied    = 0xC0000022
)

type smbConn struct {
	c         net.Conn
	to        time.Duration
	messageID uint64
	sessionID uint64
	dialect   uint16
	signing   bool
}

func dialSMB(ctx context.Context, addr string, timeout time.Duration) (*smbConn, error) {
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "445")
	}
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return &smbConn{c: c, to: timeout}, nil
}

func (s *smbConn) writePacket(payload []byte) error {
	hdr := make([]byte, 4)
	hdr[0] = 0
	hdr[1] = byte(len(payload) >> 16)
	hdr[2] = byte(len(payload) >> 8)
	hdr[3] = byte(len(payload))
	s.c.SetDeadline(time.Now().Add(s.to))
	_, err := s.c.Write(append(hdr, payload...))
	return err
}

func (s *smbConn) readPacket() ([]byte, error) {
	s.c.SetDeadline(time.Now().Add(s.to))
	var hdr [4]byte
	if _, err := readFull(s.c, hdr[:]); err != nil {
		return nil, err
	}
	n := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
	if n <= 0 || n > 16<<20 {
		return nil, fmt.Errorf("tamanho SMB inválido: %d", n)
	}
	buf := make([]byte, n)
	if _, err := readFull(s.c, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func readFull(c net.Conn, b []byte) (int, error) {
	total := 0
	for total < len(b) {
		n, err := c.Read(b[total:])
		if n > 0 {
			total += n
		}
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func (s *smbConn) smb2Header(cmd uint16) []byte {
	h := make([]byte, 64)
	copy(h[0:4], []byte{0xFE, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(h[4:], 64)
	binary.LittleEndian.PutUint16(h[12:], cmd)
	binary.LittleEndian.PutUint16(h[14:], 1)
	binary.LittleEndian.PutUint64(h[24:], s.messageID)
	binary.LittleEndian.PutUint64(h[40:], s.sessionID)
	return h
}

func smb2Status(resp []byte) uint32 {
	if len(resp) < 12 {
		return 0xFFFFFFFF
	}
	return binary.LittleEndian.Uint32(resp[8:12])
}

func (s *smbConn) negotiate(ctx context.Context) error {
	dialects := []uint16{0x0202, 0x0210, 0x0300, 0x0302}
	body := make([]byte, 36)
	binary.LittleEndian.PutUint16(body[0:], 36)
	binary.LittleEndian.PutUint16(body[2:], uint16(len(dialects)))
	binary.LittleEndian.PutUint16(body[4:], 1)
	binary.LittleEndian.PutUint32(body[8:], 0)
	for _, d := range dialects {
		body = binary.LittleEndian.AppendUint16(body, d)
	}
	s.messageID = 0
	if err := s.writePacket(append(s.smb2Header(smb2Negotiate), body...)); err != nil {
		return err
	}
	resp, err := s.readPacket()
	if err != nil {
		return err
	}
	if smb2Status(resp) != statusSuccess {
		return fmt.Errorf("NEGOTIATE status 0x%08x", smb2Status(resp))
	}
	if len(resp) < 64+4 {
		return fmt.Errorf("NEGOTIATE resposta curta")
	}
	nb := resp[64:]
	if len(nb) >= 4 {
		secMode := binary.LittleEndian.Uint16(nb[2:])
		s.signing = secMode&0x02 != 0
		s.dialect = binary.LittleEndian.Uint16(nb[4:])
	}
	return nil
}

func (s *smbConn) sessionSetup(ntHash []byte, user, domain string) (*challenge, uint32, error) {
	s.messageID++
	req := s.sessionSetupReq(ntlmType1())
	if err := s.writePacket(req); err != nil {
		return nil, 0, err
	}
	resp, err := s.readPacket()
	if err != nil {
		return nil, 0, err
	}
	st := smb2Status(resp)
	if st != statusMoreProcessing && st != statusSuccess {
		return nil, st, fmt.Errorf("SESSION_SETUP passo 1 status 0x%08x", st)
	}
	if len(resp) >= 44 {
		s.sessionID = binary.LittleEndian.Uint64(resp[40:48])
	}
	tok := extractNTLM(resp)
	if tok == nil {
		return nil, st, fmt.Errorf("Type2 não encontrado na resposta")
	}
	ch, err := parseType2(tok)
	if err != nil {
		return nil, st, err
	}
	if ntHash == nil {
		return ch, st, nil
	}
	s.messageID++
	t3, err := ntlmType3(ntHash, user, domain, "smbinfo", ch)
	if err != nil {
		return ch, 0, err
	}
	if err := s.writePacket(s.sessionSetupReq(t3)); err != nil {
		return ch, 0, err
	}
	resp2, err := s.readPacket()
	if err != nil {
		return ch, 0, err
	}
	return ch, smb2Status(resp2), nil
}

func (s *smbConn) sessionSetupReq(token []byte) []byte {
	const bodyFixed = 24
	body := make([]byte, bodyFixed)
	binary.LittleEndian.PutUint16(body[0:], 25)
	body[2] = 0
	body[3] = 1
	binary.LittleEndian.PutUint32(body[4:], 0)
	binary.LittleEndian.PutUint16(body[12:], uint16(64+bodyFixed))
	binary.LittleEndian.PutUint16(body[14:], uint16(len(token)))
	return append(append(s.smb2Header(smb2SessionSetup), body...), token...)
}

func extractNTLM(resp []byte) []byte {
	idx := indexOf(resp, ntlmSignature)
	if idx < 0 {
		return nil
	}
	return resp[idx:]
}

func indexOf(hay, needle []byte) int {
	for i := 0; i+len(needle) <= len(hay); i++ {
		match := true
		for j := range needle {
			if hay[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func dialectName(d uint16) string {
	switch d {
	case 0x0202:
		return "SMB 2.0.2"
	case 0x0210:
		return "SMB 2.1"
	case 0x0300:
		return "SMB 3.0"
	case 0x0302:
		return "SMB 3.0.2"
	case 0x0311:
		return "SMB 3.1.1"
	}
	return fmt.Sprintf("0x%04x", d)
}

func statusName(st uint32) string {
	switch st {
	case statusSuccess:
		return "STATUS_SUCCESS"
	case statusLogonFailure:
		return "STATUS_LOGON_FAILURE"
	case statusAccountDisabled:
		return "STATUS_ACCOUNT_DISABLED"
	case statusPasswordExpired:
		return "STATUS_PASSWORD_EXPIRED"
	case statusAccountLocked:
		return "STATUS_ACCOUNT_LOCKED_OUT"
	case statusAccessDenied:
		return "STATUS_ACCESS_DENIED"
	case statusMoreProcessing:
		return "STATUS_MORE_PROCESSING_REQUIRED"
	case statusPasswordMustChange:
		return "STATUS_PASSWORD_MUST_CHANGE"
	case statusAccountRestriction:
		return "STATUS_ACCOUNT_RESTRICTION"
	case statusInvalidLogonHours:
		return "STATUS_INVALID_LOGON_HOURS"
	case statusInvalidWorkstation:
		return "STATUS_INVALID_WORKSTATION"
	case statusAccountExpired:
		return "STATUS_ACCOUNT_EXPIRED"
	case statusNoLogonServers:
		return "STATUS_NO_LOGON_SERVERS"
	case statusNotSupported:
		return "STATUS_NOT_SUPPORTED"
	}
	return fmt.Sprintf("0x%08x", st)
}
