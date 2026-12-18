package proxy

import "testing"

func TestUpstreamAuthority(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{"porta padrao removida", "sistema.ceosports.com.br:443", "sistema.ceosports.com.br"},
		{"porta nao-padrao preservada", "sistema.ceosports.com.br:8443", "sistema.ceosports.com.br:8443"},
		{"sem porta passa intacto", "sistema.ceosports.com.br", "sistema.ceosports.com.br"},
		{"ipv4 porta padrao", "10.0.0.5:443", "10.0.0.5"},
		{"ipv6 porta padrao mantem colchetes", "[2606:4700::1]:443", "[2606:4700::1]"},
		{"ipv6 porta nao-padrao intacta", "[2606:4700::1]:8443", "[2606:4700::1]:8443"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := upstreamAuthority(c.in); got != c.want {
				t.Errorf("upstreamAuthority(%q) = %q, quero %q", c.in, got, c.want)
			}
		})
	}
}
