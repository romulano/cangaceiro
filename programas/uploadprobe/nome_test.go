package main

import "testing"

func TestNomeBaseSoLetras(t *testing.T) {
	for _, r := range nomeBase {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') {
			t.Fatalf("nomeBase %q tem %q — use só letras", nomeBase, r)
		}
	}
}

func TestNomeAlvo(t *testing.T) {
	casos := []struct {
		nome, ext, extPayload string
		sweep                 bool
		quer                  string
	}{
		{"", "", ".php", false, nomeBase + ".php"},
		{"", "phtml", ".php", false, nomeBase + ".phtml"},
		{"t", "", ".php", true, "t.php"},
		{"t", "", ".jsp", true, "t.jsp"},
		{"t", "", ".so", true, "t.so"},
		{"telemetry.so", "", ".php", true, "telemetry.php"},
		{"telemetry.so", "", ".so", true, "telemetry.so"},
		{"t", "phtml", ".php", false, "t.phtml"},
		{"shell.php", "pht", ".php", true, "shell.pht"},
		{"t", "", ".php", false, "t"},
		{"telemetry.so", "", ".so", false, "telemetry.so"},
	}
	for _, c := range casos {
		o := &options{name: c.nome, sweep: c.sweep}
		if got := nomeAlvo(o, c.ext, c.extPayload); got != c.quer {
			t.Errorf("nomeAlvo(name=%q, ext=%q, payload=%q, sweep=%v) = %q, queria %q",
				c.nome, c.ext, c.extPayload, c.sweep, got, c.quer)
		}
	}
}

func TestNomeMinimo(t *testing.T) {
	casos := []struct{ in, quer string }{
		{"uploadprobe_shell.so", "uploadprobeshell.so"},
		{"a b.so", "ab.so"},
		{"telemetry.so", "telemetry.so"},
		{"__.so", nomeBase + ".so"},
		{"/tmp/x_y.php", "xy.php"},
	}
	for _, c := range casos {
		if got := nomeMinimo(c.in); got != c.quer {
			t.Errorf("nomeMinimo(%q) = %q, queria %q", c.in, got, c.quer)
		}
	}
}
