package guard

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"cangaceiro/roe"
	"cangaceiro/scope"
)

type Approver func(tool, preview string) bool

type Guard struct {
	AutoApprove            bool
	Ask                    Approver
	Blocked                []string
	Scope                  *scope.Scope
	AllowReadFetchOffScope bool
	NetworkTools           map[string]bool
	// RoE: regras de engajamento (janela de tempo, rate limit, exclusões). nil = sem RoE.
	RoE *roe.RoE

	AutoScopeVhosts bool
	OnScopeExpand   func(added []string, note string)

	askMu sync.Mutex
}

func DefaultNetworkTools() map[string]bool {
	return map[string]bool{
		"bash":          true,
		"http_request":  true,
		"program_run":   true,
		"browser":       true,
		"session_start": true,
		"session_send":  true,
	}
}

func (g *Guard) Check(tool, preview string) (bool, string) {
	low := strings.ToLower(preview)
	for _, b := range g.Blocked {
		if b != "" && strings.Contains(low, strings.ToLower(b)) {
			return false, "bloqueado por regra de segurança: contém " + b
		}
	}

	if g.Scope != nil && (len(g.NetworkTools) == 0 || g.NetworkTools[tool]) {
		// Endpoints do operador (LLM, proxy, Gaiola, painel) são SEMPRE barrados,
		// mesmo quando o loopback foi liberado como alvo — a proteção é por
		// host:porta, não some com o opt-in de loopback.
		for _, ep := range scope.ConnectEndpoints(preview) {
			if g.Scope.EndpointDenied(ep) {
				return false, "endpoint protegido do operador — fora de alcance: " + ep
			}
		}
	}

	if g.Scope != nil && g.Scope.Active() && (len(g.NetworkTools) == 0 || g.NetworkTools[tool]) {
		if _, out := g.Scope.ClassifyTargets(tool, preview); len(out) > 0 {
			if !(g.AllowReadFetchOffScope && isResearchRead(tool, preview)) {
				return false, fmt.Sprintf("fora do escopo autorizado: %s", strings.Join(out, ", "))
			}
		}
	}

	// Aprovação ANTES do RoE: uma ação recusada pelo humano não pode consumir o
	// teto de rate-limit do RoE — o "hit" só deve contar quando a ação vai de
	// fato executar. Por isso o RoE é o ÚLTIMO portão (contrato do pacote roe).
	if !g.AutoApprove {
		if g.Ask == nil {
			return false, "sem aprovador configurado"
		}
		g.askMu.Lock()
		approved := g.Ask(tool, preview)
		g.askMu.Unlock()
		if !approved {
			return false, "recusado pelo humano"
		}
	}

	if g.RoE.Active() && (len(g.NetworkTools) == 0 || g.NetworkTools[tool]) {
		hosts := scope.ConnectTargets(tool, preview)
		if ok, reason := g.RoE.Check(time.Now(), tool, preview, hosts); !ok {
			return false, "RoE: " + reason
		}
	}
	return true, ""
}

func isResearchRead(tool, preview string) bool {
	if tool != "http_request" {
		return false
	}
	var a struct {
		Method string `json:"method"`
	}
	if json.Unmarshal([]byte(preview), &a) != nil {
		return false
	}
	switch strings.ToUpper(strings.TrimSpace(a.Method)) {
	case "", "GET", "HEAD", "OPTIONS":
		return true
	default:
		return false
	}
}
