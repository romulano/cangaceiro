package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"cangaceiro/store"
)

// MissionSearch busca na memória ISOLADA da missão em curso. Não há parâmetro de
// missão de propósito: o escopo sai da tarefa que está rodando.
type MissionSearch struct{ Store *store.Store }

func (t *MissionSearch) Name() string { return "mission_search" }

func (t *MissionSearch) Description() string {
	return "Busca por significado na MEMÓRIA DESTA MISSÃO: os fatos e achados que você e os outros workers já registraram. " +
		"Use antes de repetir um teste ou quando precisar de um detalhe já visto (versão, endpoint, parâmetro, usuário). " +
		"Nunca devolve nada de outras missões."
}

func (t *MissionSearch) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{
"query":{"type":"string","description":"O que procurar (ex.: 'versão do servidor web', 'endpoint de upload')."},
"limit":{"type":"integer","description":"máx. de resultados (padrão 8)."}
},"required":["query"]}`)
}

func (t *MissionSearch) Run(ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Query string `json:"query"`
		Limit int    `json:"limit"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("argumentos inválidos: %w", err)
	}
	if strings.TrimSpace(a.Query) == "" {
		return "", fmt.Errorf("query é obrigatório")
	}
	if a.Limit <= 0 {
		a.Limit = 8
	}
	hits := t.Store.BuscarMissao(ctx, a.Query, a.Limit, false)
	if len(hits) == 0 {
		return fmt.Sprintf("nada registrado nesta missão casou com %q.", a.Query), nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d registro(s) desta missão para %q:\n", len(hits), a.Query)
	for _, h := range hits {
		fmt.Fprintf(&b, "\n### %s #%d [%s] %s\n", h.Tipo, h.ID, firstNonEmpty(h.Nivel, "?"), h.Resumo)
		if h.Target != "" {
			b.WriteString("Alvo: " + h.Target + "\n")
		}
		if d := strings.TrimSpace(h.Detalhe); d != "" {
			b.WriteString(clip(d, 1500) + "\n")
		}
	}
	return strings.TrimRight(b.String(), "\n"), nil
}
