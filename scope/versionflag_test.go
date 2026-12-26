package scope

import (
	"encoding/json"
	"testing"
)

func progPv(name, args string) string {
	b, _ := json.Marshal(map[string]string{"name": name, "args": args})
	return string(b)
}

// Regressão: uma versão em quad pontilhado (ex.: "2.9.2.0") passada a um
// programa do arsenal por -banner/-version/-product NÃO pode ser lida como IP
// de alvo e barrada como "fora do escopo" (era o bug do cvecheck).
func TestGate_ProgramVersionBannerNotTarget(t *testing.T) {
	s := gateScope()
	for _, args := range []string{
		`-banner "Myrtille 2.9.2.0" -online`,
		`-product myrtille -version 2.9.2.0`,
		`-banner "Apache httpd 2.4.49"`,
		`-ver=2.9.2.0`,
		`-cpe cpe:2.3:a:myrtille:myrtille:2.9.2.0`,
	} {
		if out := outTargets(s, "program_run", progPv("cvecheck", args)); len(out) > 0 {
			t.Fatalf("versão/banner não deveria virar alvo fora do escopo; args=%q out=%v", args, out)
		}
	}
}

// O stripper só apaga o VALOR da flag de versão/banner: um alvo real em OUTRA
// flag (ou posicional) continua sendo classificado normalmente.
func TestGate_ProgramRealTargetStillClassified(t *testing.T) {
	s := gateScope()
	if out := outTargets(s, "program_run", progPv("portscan", `-alvo 9.9.9.9 -version 2.0`)); len(out) == 0 {
		t.Fatalf("alvo real FORA do escopo deveria barrar mesmo com -version presente")
	}
	if out := outTargets(s, "program_run", progPv("portscan", `172.16.12.54 -top 100 -banner "x 1.2.3.4"`)); len(out) > 0 {
		t.Fatalf("alvo EM escopo não deveria barrar (e o 1.2.3.4 do -banner é ignorado); out=%v", out)
	}
}
