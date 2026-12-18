package main

import "testing"

func TestClassificarStatus(t *testing.T) {
	casos := []struct {
		st       uint32
		esperado veredito
		nota     string
	}{
		{statusSuccess, vAceito, "logon aceito"},
		{statusLogonFailure, vRecusado, "recusa normal"},
		{statusAccountLocked, vBloqueado, "conta travada: PARAR"},
		{statusAccessDenied, vBloqueado, "o alvo recusa o método"},
		{statusNotSupported, vBloqueado, "dialeto/logon não suportado"},
		{statusPasswordExpired, vAceito, "senha certa, expirada"},
		{statusPasswordMustChange, vAceito, "senha certa, troca obrigatória"},
		{statusAccountDisabled, vAceito, "senha certa, conta desabilitada"},
		{statusInvalidLogonHours, vAceito, "senha certa, fora do horário"},
	}
	for _, c := range casos {
		v, det, _ := classificarStatus(c.st)
		if v != c.esperado {
			t.Errorf("%s (0x%08x): veredito %d, esperado %d — %s", c.nota, c.st, v, c.esperado, det)
		}
	}
}

func TestStatusDesconhecidoEhIndefinido(t *testing.T) {
	v, det, err := classificarStatus(0xC0000999)
	if v != vIndefinido || err == nil {
		t.Fatalf("v=%d det=%q err=%v", v, det, err)
	}
}

func TestLimparNomeTiraLixoDoAVPair(t *testing.T) {
	if got := limparNome("\x00"); got != "" {
		t.Fatalf("byte nulo virou domínio: %q", got)
	}
	if got := limparNome("CORP\x00"); got != "CORP" {
		t.Fatalf("got=%q", got)
	}
	if got := primeiroNaoVazio("\x00", "WORKGROUP"); got != "WORKGROUP" {
		t.Fatalf("got=%q", got)
	}
}

func TestHashNTLMDaSenhaVazia(t *testing.T) {
	h := ntlmHashDe("")
	const esperado = "31d6cfe0d16ae931b73c59d7e0c089c0"
	if got := hexDe(h); got != esperado {
		t.Fatalf("NTLM(\"\") = %s, esperado %s", got, esperado)
	}
}

func hexDe(b []byte) string {
	const d = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, d[c>>4], d[c&0xf])
	}
	return string(out)
}
