package store

import "testing"

func TestNormalizeSeverity(t *testing.T) {
	cases := map[string]string{
		"critical": "critical", "CRÍTICO": "critical", "crit": "critical",
		"high": "high", "Alto": "high", "grave": "high",
		"medium": "medium", "médio": "medium", "moderado": "medium",
		"low": "low", "baixa": "low",
		"info": "info", "": "info", "informational": "info",
		// o vetor de ataque: HTML na severidade → vira rótulo seguro
		`<img src=x onerror=alert(1)>`: "info",
		"qualquer coisa":              "info",
	}
	for in, want := range cases {
		if got := NormalizeSeverity(in); got != want {
			t.Errorf("NormalizeSeverity(%q)=%q, quero %q", in, got, want)
		}
	}
}
