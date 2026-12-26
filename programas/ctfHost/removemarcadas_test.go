package main

import (
	"strings"
	"testing"
)

func TestRemoveMarcadasPorHostLinhaSoMarcador(t *testing.T) {
	// Linha so-marcador: campos() devolve slice vazio; nao pode panicar em f[1:].
	lines := []string{
		"127.0.0.1 localhost",
		marker,
		"10.0.0.1 alvo.ctf " + marker,
	}
	out := removeMarcadasPorHost(lines, []string{"alvo.ctf"})

	for _, l := range out {
		if strings.Contains(l, "alvo.ctf") {
			t.Errorf("linha marcada de alvo.ctf deveria ter sido removida: %q", l)
		}
	}
	achouManual, achouMarcador := false, false
	for _, l := range out {
		if l == "127.0.0.1 localhost" {
			achouManual = true
		}
		if l == marker {
			achouMarcador = true
		}
	}
	if !achouManual {
		t.Errorf("linha manual deveria ser preservada; saida: %q", out)
	}
	if !achouMarcador {
		t.Errorf("linha so-marcador deveria ser preservada; saida: %q", out)
	}
}
