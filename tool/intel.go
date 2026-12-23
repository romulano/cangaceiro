package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"cangaceiro/intel"
)

type IntelSearch struct{ store *intel.Store }

func NewIntelSearch(store *intel.Store) *IntelSearch { return &IntelSearch{store: store} }

func (t *IntelSearch) Name() string { return "intel_search" }

func (t *IntelSearch) Description() string {
	return "Busca na base de inteligência do cangaceiro (avisos de CVE e exploits das fontes cadastradas pelo usuário, atualizadas periodicamente), por significado e por termo exato. Use para checar se uma tecnologia/versão/produto detectado tem CVE/exploit conhecido nas fontes curadas. Lembre: um casamento aqui é PISTA, confirme disparando no alvo."
}

func (t *IntelSearch) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "query": {"type": "string", "description": "termos: produto, versão, CVE-ID, tecnologia (ex.: 'litellm', 'CVE-2025-32463', 'spring actuator')."},
    "limit": {"type": "integer", "description": "máximo de resultados (padrão 10)."}
  },
  "required": ["query"]
}`)
}

func (t *IntelSearch) Run(ctx context.Context, raw json.RawMessage) (string, error) {
	var in struct {
		Query string `json:"query"`
		Limit int    `json:"limit"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return "", err
	}
	if strings.TrimSpace(in.Query) == "" {
		return "", fmt.Errorf("query vazia")
	}
	if in.Limit <= 0 {
		in.Limit = 10
	}
	if t.store == nil {
		return "base de inteligência indisponível", nil
	}
	items := t.store.Buscar(ctx, in.Query, in.Limit)
	if len(items) == 0 {
		ns, ni := t.store.Counts()
		return fmt.Sprintf("nenhum item na base de inteligência para %q (base: %d fontes, %d itens). Considere web_search para a internet aberta.", in.Query, ns, ni), nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d resultado(s) na base de inteligência para %q:\n", len(items), in.Query)
	for i, it := range items {
		fmt.Fprintf(&b, "\n%d. %s\n", i+1, it.Title)
		if len(it.CVEs) > 0 {
			fmt.Fprintf(&b, "   CVEs: %s\n", strings.Join(it.CVEs, ", "))
		}
		if it.Source != "" {
			fmt.Fprintf(&b, "   fonte: %s", it.Source)
			if it.Published != "" {
				fmt.Fprintf(&b, " · %s", it.Published)
			}
			b.WriteString("\n")
		}
		if it.URL != "" {
			fmt.Fprintf(&b, "   url: %s\n", it.URL)
		}
		if it.Summary != "" {
			fmt.Fprintf(&b, "   %s\n", it.Summary)
		}
	}
	b.WriteString("\n(pista, não prova: confirme disparando no alvo dentro do escopo.)")
	return b.String(), nil
}
