package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"cangaceiro/store"
)

// RecordCapability registra uma PRIMITIVA de ataque confirmada e reutilizável, para o
// planejador encadear a partir dela em vez de re-testar. É distinta de record_finding
// (achado reportável) e record_fact (observação solta).
type RecordCapability struct{ Store *store.Store }

func (t *RecordCapability) Name() string { return "record_capability" }
func (t *RecordCapability) Description() string {
	return "Registra uma CAPACIDADE/primitiva de ataque CONFIRMADA e reutilizável (ex.: 'executo JS como o " +
		"bot admin', 'leio a tabela X por SQLi', 'SSRF alcança o host interno Y', 'forjo token válido'). " +
		"Use assim que PROVAR a primitiva — mesmo antes de chegar ao objetivo final — para que o plano a " +
		"trate como DADA e encadeie o próximo elo em cima dela, sem re-testá-la. Inclua a PoC que funciona."
}
func (t *RecordCapability) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{
"kind":{"type":"string","description":"rce | sqli | xss | ssrf | lfi | upload | authz-bypass | token-forge | deserialization | leak | foothold | other"},
"target":{"type":"string","description":"Onde a primitiva vale (host/endpoint/parâmetro/identidade)."},
"summary":{"type":"string","description":"O que a capacidade PERMITE, em uma frase."},
"poc":{"type":"string","description":"A prova/payload que FUNCIONA, reutilizável (requisição/comando concreto)."},
"precond":{"type":"string","description":"Pré-condições para reusar (sessão, token, janela de tempo, ordem)."}
},"required":["summary"]}`)
}
func (t *RecordCapability) Run(ctx context.Context, raw json.RawMessage) (string, error) {
	var c struct {
		Kind    string `json:"kind"`
		Target  string `json:"target"`
		Summary string `json:"summary"`
		PoC     string `json:"poc"`
		Precond string `json:"precond"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return "", err
	}
	summary := strings.TrimSpace(c.Summary)
	if summary == "" {
		return "", fmt.Errorf("summary é obrigatório")
	}
	kind := strings.TrimSpace(c.Kind)
	if kind == "" {
		if k := store.ClassifyCapabilityKind(summary); k != "" {
			kind = k
		} else {
			kind = "other"
		}
	}
	id := t.Store.SaveCapability(store.Capability{
		Kind: kind, Target: c.Target, Summary: summary, PoC: c.PoC, Precond: c.Precond, Hyp: store.HypFrom(ctx),
	})
	return fmt.Sprintf("capacidade #%d registrada: [%s] %s", id, kind, summary), nil
}
