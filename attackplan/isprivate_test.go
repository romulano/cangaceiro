package attackplan

import "testing"

// Regressão: a versão antiga usava strings.HasPrefix(h, "172.2"), que marcava
// como privados IPs PÚBLICOS da faixa 172.2.x e 172.200–172.255 (fora de
// 172.16.0.0/12). Agora usa CIDR canônico.
func TestIsPrivate_172Publico_NaoEhPrivado(t *testing.T) {
	// 172.2.x (2º octeto 2) e 172.200/172.32/172.255 (fora de 16–31) são PÚBLICOS,
	// mas casavam o antigo prefixo "172.2". (172.16–172.31 seguem privados.)
	publicos := []string{"172.2.0.1", "172.200.1.1", "172.32.0.1", "172.255.255.255", "8.8.8.8"}
	for _, h := range publicos {
		if isPrivate(h) {
			t.Errorf("%s é público, não devia ser tratado como privado", h)
		}
	}
}

func TestIsPrivate_FaixasPrivadas(t *testing.T) {
	privados := []string{"10.0.0.1", "192.168.1.1", "172.16.0.1", "172.31.255.255", "127.0.0.1", "169.254.1.1"}
	for _, h := range privados {
		if !isPrivate(h) {
			t.Errorf("%s está numa faixa privada e devia ser privado", h)
		}
	}
	for _, h := range []string{"srv.internal", "host.local"} {
		if !isPrivate(h) {
			t.Errorf("%s (sufixo interno) devia ser privado", h)
		}
	}
}
