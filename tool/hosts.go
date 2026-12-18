package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"time"

	"cangaceiro/scope"
)

type HostsCtfHost struct {
	BinPath string
	Scope   func() *scope.Scope

	AutoScope   func() bool
	NotifyScope func(added []string, ip string)
}

func (t *HostsCtfHost) applyAutoScope(ip string, hostnames []string) []string {
	if t.AutoScope == nil || !t.AutoScope() {
		return nil
	}
	sc := t.scopeNow()
	if sc == nil || !sc.Active() || !sc.InScope(ip) {
		return nil
	}
	var line []string
	for _, h := range hostnames {
		h = strings.TrimSpace(h)
		if h == "" || !scope.ValidVhostName(h) {
			continue
		}
		if sc.IsAutoHostAt(h, ip) {
			continue
		}
		if sc.IsAutoHost(h) || !sc.InScope(h) {
			line = append(line, h)
		}
	}
	if len(line) == 0 {
		return nil
	}
	added := sc.AddAutoVhostLine(ip, line)
	if len(added) > 0 && t.NotifyScope != nil {
		t.NotifyScope(added, ip)
	}
	return added
}

func (t *HostsCtfHost) revokeAutoScope(hostnames []string) []string {
	sc := t.scopeNow()
	if sc == nil {
		return nil
	}
	seen := map[string]bool{}
	var revoked []string
	for _, h := range hostnames {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		var rm []string
		if net.ParseIP(h) != nil {
			rm = sc.RemoveAutoHostsForIP(h)
		} else {
			rm = sc.RemoveAutoHostLine(h)
		}
		for _, n := range rm {
			if !seen[n] {
				seen[n] = true
				revoked = append(revoked, n)
			}
		}
	}
	return revoked
}

func (t *HostsCtfHost) scopeNow() *scope.Scope {
	if t.Scope == nil {
		return nil
	}
	return t.Scope()
}

func (t *HostsCtfHost) Name() string { return "etc_hosts" }

func (t *HostsCtfHost) Description() string {
	return "Mapeia um hostname de alvo para um IP em /etc/hosts (sem sudo, via helper setuid), " +
		"para resolver nomes do escopo da missão (ex.: vhost de CTF, domínio interno). " +
		"action: add (precisa de ip + hostnames), del (remove pelo hostname ou ip) ou list. " +
		"Só funciona com o IP dentro do escopo autorizado; nunca mexe em entradas manuais do " +
		"sistema (localhost etc.) — essas são sempre preservadas."
}

func (t *HostsCtfHost) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "action": {"type": "string", "description": "add | del | list"},
    "ip": {"type": "string", "description": "IP do alvo (obrigatório em add; precisa estar no escopo)."},
    "hostnames": {"type": "array", "items": {"type": "string"}, "description": "nomes a mapear (add) ou a remover (del)."}
  },
  "required": ["action"]
}`)
}

func (t *HostsCtfHost) Run(ctx context.Context, raw json.RawMessage) (string, error) {
	var in struct {
		Action    string   `json:"action"`
		IP        string   `json:"ip"`
		Hostnames []string `json:"hostnames"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return "", err
	}
	if t.BinPath == "" {
		return "helper 'ctfHost' indisponível (não configurado)", nil
	}

	var args []string
	action := strings.ToLower(strings.TrimSpace(in.Action))
	switch action {
	case "add":
		if in.IP == "" || len(in.Hostnames) == 0 {
			return "", fmt.Errorf("add precisa de ip e hostnames")
		}
		sc := t.scopeNow()
		if sc == nil || !sc.Active() {
			return "", fmt.Errorf("sem escopo autorizado configurado: recuso mapear hosts fora de uma missão com escopo")
		}
		if !sc.InScope(in.IP) {
			return "", fmt.Errorf("IP %q fora do escopo autorizado da missão", in.IP)
		}
		args = append([]string{"add", in.IP}, in.Hostnames...)
	case "del":
		if len(in.Hostnames) == 0 {
			return "", fmt.Errorf("del precisa de ao menos um hostname ou ip")
		}
		args = append([]string{"del"}, in.Hostnames...)
	case "list":
		args = []string{"list"}
	default:
		return "", fmt.Errorf("action inválida: %q (use add, del ou list)", in.Action)
	}

	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, t.BinPath, args...)
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	var revokeNote string
	if action == "del" {
		if revoked := t.revokeAutoScope(in.Hostnames); len(revoked) > 0 {
			revokeNote = "\n[escopo] vhost(s) revogado(s) do escopo (desmapeados do /etc/hosts): " + strings.Join(revoked, ", ")
		}
	}
	if err != nil {
		if text == "" {
			text = err.Error()
		}
		return text + revokeNote, nil
	}
	if text == "" {
		text = "(sem saída)"
	}
	if action == "add" {
		if added := t.applyAutoScope(in.IP, in.Hostnames); len(added) > 0 {
			text += "\n[escopo] vhost(s) incluído(s) automaticamente no escopo (apontam para " + in.IP + ", já autorizado): " + strings.Join(added, ", ")
		}
	}
	return text + revokeNote, nil
}
