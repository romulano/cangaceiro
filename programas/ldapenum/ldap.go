package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

func ldapErrName(code int) string {
	switch code {
	case 0:
		return "success"
	case 1:
		return "operationsError"
	case 8:
		return "strongerAuthRequired"
	case 14:
		return "saslBindInProgress"
	case 32:
		return "noSuchObject"
	case 48:
		return "inappropriateAuth"
	case 49:
		return "invalidCredentials"
	case 50:
		return "insufficientAccessRights"
	case 53:
		return "unwillingToPerform"
	}
	return "código " + itoa(code)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}

const pagedResultsOID = "1.2.840.113556.1.4.319"

const maxLDAPMessage = 64 << 20

const (
	scopeBase = 0
	scopeOne  = 1
	scopeSub  = 2
)

type ldapConn struct {
	c       net.Conn
	br      *bufio.Reader
	msg     int32
	to      time.Duration
	onEntry func(entry)
}

func dialLDAP(ctx context.Context, addr string, useTLS bool, timeout time.Duration) (*ldapConn, error) {
	d := net.Dialer{Timeout: timeout}
	var c net.Conn
	var err error
	if useTLS {
		c, err = tls.DialWithDialer(&d, "tcp", addr, &tls.Config{InsecureSkipVerify: true})
	} else {
		c, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	return &ldapConn{c: c, br: bufio.NewReaderSize(c, 1<<20), to: timeout}, nil
}

func (l *ldapConn) nextID() int32 { l.msg++; return l.msg }

func (l *ldapConn) send(protocolOp []byte, controls []byte) (berNode, error) {
	id := l.nextID()
	parts := [][]byte{berInteger(int(id)), protocolOp}
	if controls != nil {
		parts = append(parts, berCtx(0, true, controls))
	}
	msg := berSequence(parts...)
	l.c.SetDeadline(time.Now().Add(l.to))
	if _, err := l.c.Write(msg); err != nil {
		return berNode{}, err
	}
	return l.readMessage()
}

func (l *ldapConn) readMessage() (berNode, error) {
	l.c.SetDeadline(time.Now().Add(l.to))
	hdr, err := l.br.Peek(2)
	if err != nil {
		return berNode{}, err
	}
	if hdr[0] != berSeq {
		return berNode{}, fmt.Errorf("resposta LDAP não é SEQUENCE (0x%02x)", hdr[0])
	}
	total, headerSize, err := l.peekLen()
	if err != nil {
		return berNode{}, err
	}
	if total < 0 || total > maxLDAPMessage {
		return berNode{}, fmt.Errorf("resposta LDAP com tamanho inválido (%d)", total)
	}
	full := make([]byte, headerSize+total)
	if _, err := readFull(l.br, full); err != nil {
		return berNode{}, err
	}
	node, _, err := parseBER(full, 0)
	return node, err
}

func (l *ldapConn) peekLen() (int, int, error) {
	p, err := l.br.Peek(2)
	if err != nil {
		return 0, 0, err
	}
	if p[1]&0x80 == 0 {
		return int(p[1]), 2, nil
	}
	nb := int(p[1] & 0x7f)
	if nb == 0 || nb > 4 {
		return 0, 0, fmt.Errorf("resposta LDAP com comprimento inválido")
	}
	p, err = l.br.Peek(2 + nb)
	if err != nil {
		return 0, 0, err
	}
	l2 := 0
	for i := 0; i < nb; i++ {
		l2 = l2<<8 | int(p[2+i])
	}
	if l2 < 0 {
		return 0, 0, fmt.Errorf("resposta LDAP com comprimento inválido")
	}
	return l2, 2 + nb, nil
}

func readFull(r *bufio.Reader, b []byte) (int, error) {
	total := 0
	for total < len(b) {
		n, err := r.Read(b[total:])
		if n > 0 {
			total += n
		}
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func ldapResult(op berNode) (int, string) {
	kids, err := op.children()
	if err != nil || len(kids) < 3 {
		return -1, "resposta malformada"
	}
	return kids[0].asInt(), string(kids[2].content)
}

func (l *ldapConn) bindAnonymous() error { return l.bindSimple("", "") }

func (l *ldapConn) bindSimple(dn, password string) error {
	req := berApp(0, true,
		concat(berInteger(3), berString(dn), berCtx(0, false, []byte(password))))
	resp, err := l.send(req, nil)
	if err != nil {
		return err
	}
	op, err := firstProtocolOp(resp)
	if err != nil {
		return err
	}
	code, msg := ldapResult(op)
	if code != 0 {
		return fmt.Errorf("bind falhou: código %d (%s) %s", code, ldapErrName(code), msg)
	}
	return nil
}

func (l *ldapConn) bindNTLM(ntHash []byte, user, domain string) error {
	sasl1 := saslCreds("GSS-SPNEGO", ntlmType1())
	resp, err := l.send(berApp(0, true, concat(berInteger(3), berString(""), sasl1)), nil)
	if err != nil {
		return err
	}
	op, err := firstProtocolOp(resp)
	if err != nil {
		return err
	}
	code, msg := ldapResult(op)
	if code != 14 && code != 0 {
		return fmt.Errorf("SASL passo 1: código %d (%s) %s", code, ldapErrName(code), msg)
	}
	serverToken := extractSaslCreds(op)
	if serverToken == nil {
		return fmt.Errorf("servidor não devolveu o challenge NTLM (SASL creds ausentes)")
	}
	ch, err := parseType2(serverToken)
	if err != nil {
		return err
	}
	t3, err := ntlmType3(ntHash, user, domain, "WORKSTATION", ch)
	if err != nil {
		return err
	}
	sasl2 := saslCreds("GSS-SPNEGO", t3)
	resp2, err := l.send(berApp(0, true, concat(berInteger(3), berString(""), sasl2)), nil)
	if err != nil {
		return err
	}
	op2, err := firstProtocolOp(resp2)
	if err != nil {
		return err
	}
	code2, msg2 := ldapResult(op2)
	if code2 != 0 {
		return fmt.Errorf("bind NTLM falhou: código %d (%s) %s", code2, ldapErrName(code2), msg2)
	}
	return nil
}

func saslCreds(mech string, token []byte) []byte {
	return berCtx(3, true, concat(berString(mech), berBytes(token)))
}

func extractSaslCreds(op berNode) []byte {
	kids, err := op.children()
	if err != nil {
		return nil
	}
	for _, k := range kids {
		if k.class == 2 && k.num == 7 {
			return k.content
		}
	}
	return nil
}

type entry struct {
	DN    string
	Attrs map[string][]string
}

func (l *ldapConn) search(baseDN string, scope int, filter string, attrs []string, pageSize int) ([]entry, error) {
	filt, err := parseFilter(filter)
	if err != nil {
		return nil, fmt.Errorf("filtro inválido: %w", err)
	}
	var attrSel []byte
	for _, a := range attrs {
		attrSel = append(attrSel, berString(a)...)
	}

	var out []entry
	var cookie []byte
	for {
		req := berApp(3, true, concat(
			berString(baseDN),
			berEnumerated(scope),
			berEnumerated(0),
			berInteger(0),
			berInteger(0),
			berBoolean(false),
			filt,
			berSequence(attrSel),
		))
		var controls []byte
		if pageSize > 0 {
			pc := berSequence(berInteger(pageSize), berBytes(cookie))
			controls = berSequence(berString(pagedResultsOID), berBytes(pc))
		}
		if _, err := l.writeMsg(req, controls); err != nil {
			return out, err
		}
		newCookie, err := l.readSearchResults(&out)
		if err != nil {
			return out, err
		}
		if pageSize == 0 || len(newCookie) == 0 {
			break
		}
		cookie = newCookie
	}
	return out, nil
}

func (l *ldapConn) writeMsg(op, controls []byte) (int32, error) {
	id := l.nextID()
	parts := [][]byte{berInteger(int(id)), op}
	if controls != nil {
		parts = append(parts, berCtx(0, true, controls))
	}
	l.c.SetDeadline(time.Now().Add(l.to))
	_, err := l.c.Write(berSequence(parts...))
	return id, err
}

func (l *ldapConn) readSearchResults(out *[]entry) ([]byte, error) {
	var cookie []byte
	for {
		msg, err := l.readMessage()
		if err != nil {
			return cookie, err
		}
		kids, err := msg.children()
		if err != nil || len(kids) < 2 {
			return cookie, fmt.Errorf("mensagem de busca malformada")
		}
		op := kids[1]
		switch {
		case op.class == 1 && op.num == 4:
			if e, ok := parseEntry(op); ok {
				*out = append(*out, e)
				if l.onEntry != nil {
					l.onEntry(e)
				}
			}
		case op.class == 1 && op.num == 5:
			code, m := ldapResult(op)
			if code != 0 && code != 4 {
				return cookie, fmt.Errorf("busca terminou com código %d (%s) %s", code, ldapErrName(code), m)
			}
			if len(kids) >= 3 {
				cookie = extractPagedCookie(kids[2])
			}
			return cookie, nil
		case op.class == 1 && op.num == 19:
		default:
		}
	}
}

func extractPagedCookie(controls berNode) []byte {
	cs, err := controls.children()
	if err != nil {
		return nil
	}
	for _, c := range cs {
		kids, _ := c.children()
		if len(kids) >= 2 && string(kids[0].content) == pagedResultsOID {
			val := kids[len(kids)-1]
			inner, _, err := parseBER(val.content, 0)
			if err == nil {
				ik, _ := inner.children()
				if len(ik) >= 2 {
					return ik[1].content
				}
			}
		}
	}
	return nil
}

func parseEntry(op berNode) (entry, bool) {
	kids, err := op.children()
	if err != nil || len(kids) < 2 {
		return entry{}, false
	}
	e := entry{DN: string(kids[0].content), Attrs: map[string][]string{}}
	attrList, err := kids[1].children()
	if err != nil {
		return e, true
	}
	for _, a := range attrList {
		ak, err := a.children()
		if err != nil || len(ak) < 2 {
			continue
		}
		name := string(ak[0].content)
		vals, _ := ak[1].children()
		for _, v := range vals {
			e.Attrs[name] = append(e.Attrs[name], string(v.content))
		}
	}
	return e, true
}

func firstProtocolOp(msg berNode) (berNode, error) {
	kids, err := msg.children()
	if err != nil || len(kids) < 2 {
		return berNode{}, fmt.Errorf("LDAPMessage malformada")
	}
	return kids[1], nil
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

var _ = binary.LittleEndian
