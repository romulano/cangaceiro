package main

import (
	"net/url"
	"testing"
)

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatalf("base inválida %q: %v", s, err)
	}
	return u
}

func TestHostEfetivoCanario(t *testing.T) {
	base := mustURL(t, "https://alvo.exemplo/login?next=/painel")
	const c = "canary.openredir.test"
	// Location que DEVE casar o canário
	externos := []string{
		"https://canary.openredir.test/",
		"http://canary.openredir.test/x",
		"//canary.openredir.test/",
		"https:/canary.openredir.test/",
		"https:\\\\canary.openredir.test\\",
		"/\\canary.openredir.test/",
		"https://user@canary.openredir.test/",
		"https://canary.openredir.test:8443/",
		"https://sub.canary.openredir.test/",
	}
	for _, loc := range externos {
		h, via := hostEfetivo(loc, base)
		if via == "" || !hostBate(h, c) {
			t.Errorf("esperava casar canário em %q, veio host=%q via=%q", loc, h, via)
		}
	}
}

func TestHostEfetivoSeguro(t *testing.T) {
	base := mustURL(t, "https://alvo.exemplo/login?next=/painel")
	const c = "canary.openredir.test"
	// Location que NÃO pode virar achado (mesmo host / relativo)
	seguros := []string{
		"/painel",
		"/painel?x=1",
		"https://alvo.exemplo/painel",
		"//alvo.exemplo/painel",
		"",
	}
	for _, loc := range seguros {
		h, _ := hostEfetivo(loc, base)
		if hostBate(h, c) {
			t.Errorf("falso positivo: %q casou canário (host=%q)", loc, h)
		}
	}
}

func TestHostBate(t *testing.T) {
	casos := []struct {
		host, canary string
		want         bool
	}{
		{"canary.openredir.test", "canary.openredir.test", true},
		{"sub.canary.openredir.test", "canary.openredir.test", true},
		{"canary.openredir.test.", "canary.openredir.test", true},
		{"evilcanary.openredir.test", "canary.openredir.test", false},
		{"alvo.exemplo", "canary.openredir.test", false},
		{"", "canary.openredir.test", false},
	}
	for _, c := range casos {
		if got := hostBate(c.host, c.canary); got != c.want {
			t.Errorf("hostBate(%q,%q)=%v, queria %v", c.host, c.canary, got, c.want)
		}
	}
}

func TestPayloadsNaoVazio(t *testing.T) {
	if len(payloads("x.test")) < 6 {
		t.Fatal("poucos payloads")
	}
}

// regressão: Location Unicode que mudava o nº de bytes no ToLower estourava slice.
func TestHostEfetivoUnicodeNaoPanica(t *testing.T) {
	base := mustURL(t, "https://alvo.exemplo/login?next=/x")
	for _, loc := range []string{"/ȺȺ:/x", "Ⱥ:/ȺȺ", "/\u023a\u023a:/y", "İ:/İ"} {
		h, _ := hostEfetivo(loc, base) // não pode entrar em panic
		if hostBate(h, "canary.openredir.test") {
			t.Errorf("Unicode %q não devia casar canário (host=%q)", loc, h)
		}
	}
}

// regressão: %2f não é barra estrutural p/ navegador; não pode virar achado.
func TestHostEfetivoNaoDecodificaPercent(t *testing.T) {
	base := mustURL(t, "https://alvo.exemplo/login?next=/x")
	for _, loc := range []string{
		"%2f%2fcanary.openredir.test%2f",
		"/%2fcanary.openredir.test/",
		"/%2f%2fcanary.openredir.test",
	} {
		h, via := hostEfetivo(loc, base)
		if hostBate(h, "canary.openredir.test") {
			t.Errorf("falso positivo via %%2f em %q (host=%q via=%q)", loc, h, via)
		}
	}
}
