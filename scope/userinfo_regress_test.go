package scope

import "testing"

func inList(hs []string, want string) bool {
	for _, h := range hs {
		if h == want {
			return true
		}
	}
	return false
}

// Regressão: string de conexão com userinfo cujo VERBO não está em networkCmds
// (impacket-secretsdump) — o host depois do '@' é alvo real e deve barrar se
// estiver fora do escopo. Antes a regra do '@' descartava qualquer host após
// '@', gerando falso-negativo (o alvo escapava da checagem de escopo).
func TestUserinfoHost_VerboNaoRede_Barra(t *testing.T) {
	out := classifyOut("brazilianhotwife.com", `impacket-secretsdump CORP/admin:pass@evil.example.com`)
	if !inList(out, "evil.example.com") {
		t.Fatalf("host de conexão (userinfo) fora do escopo deve barrar; out=%v", out)
	}
}

// Contrapartida: o MESMO host, mas EM escopo, não pode ser falso-positivo.
func TestUserinfoHost_VerboNaoRede_EmEscopo_NaoBarra(t *testing.T) {
	out := classifyOut("brazilianhotwife.com", `impacket-secretsdump CORP/admin:pass@brazilianhotwife.com`)
	if len(out) > 0 {
		t.Fatalf("host de conexão em escopo não é fora-de-escopo; out=%v", out)
	}
}

// Regressão hostFromURL: uma URL com userinfo cujo host está EM escopo não pode
// virar o pseudo-host "admin" (que, fora do escopo, bloquearia um alvo legítimo).
func TestURLUserinfo_HostEmEscopo_NaoBarra(t *testing.T) {
	out := classifyOut("brazilianhotwife.com", `curl -s https://admin:pass@brazilianhotwife.com/wp-login.php`)
	if len(out) > 0 {
		t.Fatalf("userinfo numa URL em escopo não devia gerar alvo fora de escopo; out=%v", out)
	}
}
