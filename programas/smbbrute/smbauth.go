package main

import (
	"context"
	"fmt"
	"strings"
	"time"
)

const (
	statusPasswordMustChange = 0xC0000224
	statusAccountRestriction = 0xC000006E
	statusInvalidLogonHours  = 0xC000006F
	statusInvalidWorkstation = 0xC0000070
	statusAccountExpired     = 0xC0000193
	statusNoLogonServers     = 0xC000005E
	statusNotSupported       = 0xC00000BB
)

type smbProto struct {
	addr    string
	dominio string
	timeout time.Duration

	Alvo     string
	Dominio  string
	SO       string
	Signing  bool
	NullAuth bool
}

func (p *smbProto) Preparar(ctx context.Context) (string, error) {
	c, err := dialSMB(ctx, p.addr, p.timeout)
	if err != nil {
		return "", err
	}
	defer c.c.Close()
	if err := c.negotiate(ctx); err != nil {
		return "", err
	}
	p.Signing = c.signing
	ch, _, err := c.sessionSetup(nil, "", "")
	if err != nil {
		return fmt.Sprintf("SMB %s (sem Type2: %v)", dialectName(c.dialect), err), nil
	}
	p.Alvo, p.SO = primeiroNaoVazio(ch.dnsComputer, ch.netbiosComputer), ch.osVersion
	p.Dominio = primeiroNaoVazio(ch.dnsDomain, ch.netbiosDomain)
	if p.dominio == "" && p.Dominio != "" {
		p.dominio = p.Dominio
	}
	if c2, err := dialSMB(ctx, p.addr, p.timeout); err == nil {
		defer c2.c.Close()
		if err := c2.negotiate(ctx); err == nil {
			if _, st, err := c2.sessionSetup(ntlmHashDe(""), "", p.dominio); err == nil && st == statusSuccess {
				p.NullAuth = true
			}
		}
	}
	desc := fmt.Sprintf("SMB %s — host %q domínio %q %s, signing=%v, null-auth=%v",
		dialectName(c.dialect), p.Alvo, p.Dominio, p.SO, p.Signing, p.NullAuth)
	return desc, nil
}

func primeiroNaoVazio(vs ...string) string {
	for _, v := range vs {
		if v := limparNome(v); v != "" {
			return v
		}
	}
	return ""
}

func limparNome(s string) string {
	limpo := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(limpo)
}

func ntlmHashDe(senha string) []byte {
	h := ntlmBytes(senha)
	return h[:]
}

func (p *smbProto) Tentar(ctx context.Context, usuario, senha string) (veredito, string, error) {
	c, err := dialSMB(ctx, p.addr, p.timeout)
	if err != nil {
		return vIndefinido, "", err
	}
	defer c.c.Close()
	if err := c.negotiate(ctx); err != nil {
		return vIndefinido, "", err
	}
	_, st, err := c.sessionSetup(ntlmHashDe(senha), usuario, p.dominio)
	if err != nil && st == 0 {
		return vIndefinido, "", err
	}
	return classificarStatus(st)
}

func classificarStatus(st uint32) (veredito, string, error) {
	nome := statusName(st)
	switch st {
	case statusSuccess:
		return vAceito, nome, nil

	case statusPasswordExpired, statusPasswordMustChange, statusAccountDisabled,
		statusAccountRestriction, statusInvalidLogonHours, statusInvalidWorkstation,
		statusAccountExpired:
		return vAceito, nome + " (a senha está correta; o logon foi recusado por política)", nil

	case statusAccountLocked:
		return vBloqueado, nome, nil

	case statusLogonFailure:
		return vRecusado, nome, nil

	case statusAccessDenied, statusNotSupported, statusNoLogonServers:
		return vBloqueado, nome + " (o alvo recusa este logon independentemente da senha)", nil
	}
	return vIndefinido, nome, fmt.Errorf("status inesperado: %s", nome)
}
