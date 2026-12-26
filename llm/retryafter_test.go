package llm

import (
	"net/http"
	"testing"
	"time"
)

// Regressão: o laço de retry agora honra Retry-After (segundos ou data HTTP) em
// 429/503. parseRetryAfter converte o cabeçalho; valores ausentes/ilegíveis/no
// passado dão 0 (cai no backoff normal).
func TestParseRetryAfter_Segundos(t *testing.T) {
	if got := parseRetryAfter("5"); got != 5*time.Second {
		t.Fatalf("parseRetryAfter(5) = %v", got)
	}
	for _, v := range []string{"", "0", "-3", "abc", "  "} {
		if got := parseRetryAfter(v); got != 0 {
			t.Errorf("parseRetryAfter(%q) = %v; queria 0", v, got)
		}
	}
}

func TestParseRetryAfter_DataHTTP(t *testing.T) {
	futuro := time.Now().Add(1 * time.Hour).UTC().Format(http.TimeFormat)
	if got := parseRetryAfter(futuro); got <= 30*time.Minute {
		t.Fatalf("data ~1h no futuro devia dar >30min; deu %v", got)
	}
	passado := time.Now().Add(-1 * time.Hour).UTC().Format(http.TimeFormat)
	if got := parseRetryAfter(passado); got != 0 {
		t.Fatalf("data no passado devia dar 0; deu %v", got)
	}
}
