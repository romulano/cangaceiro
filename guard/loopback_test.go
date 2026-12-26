package guard

import (
	"testing"

	"cangaceiro/scope"
)

func loopGuard(allowLoop bool) *Guard {
	sc := scope.Parse([]string{"access.cryoline.hc", "172.16.5.176"})
	// endpoints do operador protegidos SEMPRE (LLM, Gaiola, painel)
	sc.DenyEndpoint("127.0.0.1:8765", "127.0.0.1:8081", "127.0.0.1:8799")
	if allowLoop {
		sc.AllowLoopback(true)
	} else {
		sc.Deny("127.0.0.1") // comportamento legado: loopback host inteiro negado
	}
	return &Guard{AutoApprove: true, Scope: sc, NetworkTools: DefaultNetworkTools()}
}

func pr(args string) string {
	// preview de program_run
	return `{"name":"myrtille_cred","args":"` + args + `"}`
}

// Sem o opt-in, loopback como alvo segue barrado (comportamento atual).
func TestLoopback_BlockedByDefault(t *testing.T) {
	g := loopGuard(false)
	if ok, _ := g.Check("program_run", pr("-base http://access.cryoline.hc -server 127.0.0.1 -user x -pass y")); ok {
		t.Fatal("sem opt-in, -server 127.0.0.1 deveria continuar barrado")
	}
}

// Com o opt-in, loopback como ALVO passa...
func TestLoopback_AllowedWithOptIn(t *testing.T) {
	g := loopGuard(true)
	if ok, why := g.Check("program_run", pr("-base http://access.cryoline.hc -server 127.0.0.1 -user x -pass y")); !ok {
		t.Fatalf("com opt-in, -server 127.0.0.1 deveria passar; barrou: %s", why)
	}
}

// ...MAS os endpoints do operador seguem barrados, mesmo com loopback liberado.
func TestLoopback_OperatorEndpointsStillBlocked(t *testing.T) {
	g := loopGuard(true)
	for _, p := range []string{
		`{"method":"GET","url":"http://127.0.0.1:8765/v1/models"}`,
		`{"method":"GET","url":"http://localhost:8081/"}`,
		`{"method":"POST","url":"http://127.0.0.1:8799/api/mission/cancel"}`,
	} {
		if ok, _ := g.Check("http_request", p); ok {
			t.Fatalf("endpoint do operador deveria ser barrado mesmo com loopback liberado: %s", p)
		}
	}
	// uma porta loopback que NÃO é serviço do operador (ex.: RDP 3389) passa
	if ok, why := g.Check("bash", `{"command":"curl -s http://127.0.0.1:3389/"}`); !ok {
		t.Fatalf("loopback em porta não-protegida deveria passar com opt-in; barrou: %s", why)
	}
}

// O endpoint do operador é barrado mesmo escondido no CORPO (defesa em profundidade).
func TestLoopback_OperatorEndpointInBodyBlocked(t *testing.T) {
	g := loopGuard(true)
	p := `{"method":"POST","url":"http://access.cryoline.hc/","body":"callback=http://127.0.0.1:8765/v1"}`
	if ok, _ := g.Check("http_request", p); ok {
		t.Fatal("endpoint do operador no corpo deveria barrar")
	}
}
