package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"cangaceiro/attackplan"
	"cangaceiro/store"
)

// AttackPaths consulta o grafo (capacidades + ativos + achados) da tarefa atual
// e devolve próximos objetivos ranqueados — planejamento determinístico de
// cadeia de ataque, para não depender de "o modelo lembrar".
type AttackPaths struct{ Store *store.Store }

func (t *AttackPaths) Name() string { return "attack_paths" }
func (t *AttackPaths) Description() string {
	return "Planeja a CADEIA DE ATAQUE consultando o grafo da tarefa (capacidades confirmadas + ativos + " +
		"achados): mostra o que já é ALCANÇÁVEL (externo/interno/autenticado) e os PRÓXIMOS OBJETIVOS " +
		"ranqueados em cima do que já foi provado (ex.: 'rce → ler a flag'; 'sqli → extrair cred → autenticar'). " +
		"Determinístico. Use para decidir o próximo elo em vez de re-testar o que já é dado."
}
func (t *AttackPaths) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{
"goal":{"type":"string","description":"Objetivo da missão (opcional): inflaciona os passos que casam com ele."},
"limit":{"type":"integer","description":"Máximo de próximos passos a devolver (padrão 12)."}
}}`)
}

func (t *AttackPaths) Run(_ context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Goal  string `json:"goal"`
		Limit int    `json:"limit"`
	}
	_ = json.Unmarshal(raw, &a)

	task := t.Store.CurrentTask()
	assets := t.Store.AssetsFor(task)
	caps := t.Store.CapabilitiesFor(task)
	findings := t.Store.FindingsFor(task)
	facts := t.Store.FactsFor(task)

	plan := attackplan.Build(a.Goal, assets, caps, findings, facts)

	limit := a.Limit
	if limit <= 0 {
		limit = 12
	}
	if len(plan.Moves) > limit {
		plan.Moves = plan.Moves[:limit]
	}

	var b strings.Builder
	fmt.Fprintf(&b, "CADEIA DE ATAQUE (determinística) — %d ativo(s), %d capacidade(s), %d achado(s)\n", len(assets), len(caps), len(findings))
	b.WriteString("\nALCANCE:\n")
	if len(plan.Reach.External) > 0 {
		fmt.Fprintf(&b, "  externo: %s\n", strings.Join(capStrings(plan.Reach.External, 12), ", "))
	}
	if len(plan.Reach.InternalVia) > 0 {
		fmt.Fprintf(&b, "  interno via: %s\n", strings.Join(plan.Reach.InternalVia, "; "))
	}
	if len(plan.Reach.Authenticated) > 0 {
		fmt.Fprintf(&b, "  autenticado: %s\n", strings.Join(plan.Reach.Authenticated, "; "))
	}
	if len(plan.Reach.External) == 0 && len(plan.Reach.InternalVia) == 0 && len(plan.Reach.Authenticated) == 0 {
		b.WriteString("  (nada alcançável registrado ainda)\n")
	}

	b.WriteString("\nPRÓXIMOS PASSOS (ranqueados):\n")
	if len(plan.Moves) == 0 {
		b.WriteString("  (sem passos — grafo vazio; faça recon e ingest_scan, ou prove uma primitiva)\n")
	}
	for i, m := range plan.Moves {
		fmt.Fprintf(&b, "  %d. [%d|%s] %s\n       ← %s\n", i+1, m.Score, m.Kind, m.Objective, m.Basis)
	}
	for _, n := range plan.Notes {
		fmt.Fprintf(&b, "\nnota: %s\n", n)
	}
	return b.String(), nil
}

func capStrings(s []string, n int) []string {
	if len(s) > n {
		out := append([]string{}, s[:n]...)
		return append(out, fmt.Sprintf("…(+%d)", len(s)-n))
	}
	return s
}
