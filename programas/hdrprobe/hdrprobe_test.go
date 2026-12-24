package main

import "testing"

func TestFrameAncestorsAny(t *testing.T) {
	if frameAncestorsAny(nil) {
		t.Error("sem CSP não tem frame-ancestors")
	}
	if frameAncestorsAny([]string{"default-src 'self'"}) {
		t.Error("CSP sem frame-ancestors")
	}
	// regressão: frame-ancestors num header CSP posterior deve contar
	if !frameAncestorsAny([]string{"default-src 'self'", "frame-ancestors 'none'"}) {
		t.Error("frame-ancestors no 2º header CSP não detectado")
	}
	if !frameAncestorsAny([]string{"frame-ancestors 'self'"}) {
		t.Error("frame-ancestors direto não detectado")
	}
}

func TestTemFlagHdr(t *testing.T) {
	// regressão: nome do cookie contendo 'secure' não pode mascarar a falta do atributo
	if temFlag("__Secure-session=abc; HttpOnly; SameSite=Strict", "secure") {
		t.Error("nome __Secure-session não é o atributo Secure")
	}
	if !temFlag("sid=1; Secure; HttpOnly", "secure") {
		t.Error("atributo Secure real não detectado")
	}
	if !temFlag("sid=1; httponly", "HttpOnly") {
		t.Error("httponly case-insensitive falhou")
	}
	if temFlag("httponly_pref=1; Path=/", "httponly") {
		t.Error("nome httponly_pref não é o atributo HttpOnly")
	}
}

func TestSameSiteHdr(t *testing.T) {
	if sameSite("sid=1; samesite=none; secure") != "none" {
		t.Error("samesite=none não detectado")
	}
	if sameSite("sid=1; path=/") != "" {
		t.Error("samesite ausente deve ser vazio")
	}
}
