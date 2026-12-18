package guard

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"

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

	AutoScopeVhosts bool
	OnScopeExpand   func(added []string, note string)

	askMu sync.Mutex
}

func DefaultNetworkTools() map[string]bool {
	return map[string]bool{
		"bash":         true,
		"http_request": true,
		"program_run":  true,
		"browser":      true,
	}
}

func (g *Guard) Check(tool, preview string) (bool, string) {
	low := strings.ToLower(preview)
	for _, b := range g.Blocked {
		if b != "" && strings.Contains(low, strings.ToLower(b)) {
			return false, "bloqueado por regra de segurança: contém " + b
		}
	}

	if g.Scope != nil && g.Scope.Active() && (len(g.NetworkTools) == 0 || g.NetworkTools[tool]) {
		if _, out := g.Scope.ClassifyTargets(tool, preview); len(out) > 0 {
			if !(g.AllowReadFetchOffScope && isResearchRead(tool, preview)) {
				return false, fmt.Sprintf("fora do escopo autorizado: %s", strings.Join(out, ", "))
			}
		}
	}

	if g.AutoApprove {
		return true, ""
	}
	if g.Ask == nil {
		return false, "sem aprovador configurado"
	}
	g.askMu.Lock()
	approved := g.Ask(tool, preview)
	g.askMu.Unlock()
	if approved {
		return true, ""
	}
	return false, "recusado pelo humano"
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
