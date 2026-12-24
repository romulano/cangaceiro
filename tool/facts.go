package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"cangaceiro/store"
)

type RecordFact struct{ Store *store.Store }

func (t *RecordFact) Name() string { return "record_fact" }
func (t *RecordFact) Description() string {
	return "Registra uma observação/conclusão ligada a um alvo (porta aberta, tecnologia, parâmetro, " +
		"comportamento, suspeita). Use para passar conhecimento adiante. Não é para vulnerabilidade " +
		"confirmada — para isso use record_finding."
}
func (t *RecordFact) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{
"target":{"type":"string","description":"Host/endpoint a que o fato se refere."},
"summary":{"type":"string","description":"Uma frase resumindo o que foi observado."},
"detail":{"type":"string","description":"Detalhe/contexto, apoiado no que você realmente executou."},
"confidence":{"type":"string","description":"observed (vi diretamente) | inferred (deduzi do comportamento)."}
},"required":["summary"]}`)
}
func (t *RecordFact) Run(ctx context.Context, raw json.RawMessage) (string, error) {
	var f struct {
		Target      string `json:"target"`
		Summary     string `json:"summary"`
		Detail      string `json:"detail"`
		Confidence  string `json:"confidence"`
		Text        string `json:"text"`
		Note        string `json:"note"`
		Observation string `json:"observation"`
		Message     string `json:"message"`
		Fact        string `json:"fact"`
		Content     string `json:"content"`
		Conclusion  string `json:"conclusion"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return "", err
	}
	summary := strings.TrimSpace(f.Summary)
	if summary == "" {
		for _, alt := range []string{f.Text, f.Note, f.Observation, f.Message, f.Fact, f.Content, f.Conclusion} {
			if s := strings.TrimSpace(alt); s != "" {
				summary = s
				break
			}
		}
	}
	if summary == "" {
		summary = firstLine(f.Detail)
	}
	if summary == "" {
		return "", fmt.Errorf("summary (ou detail) é obrigatório")
	}
	id := t.Store.SaveFact(store.Fact{Target: f.Target, Summary: summary, Detail: f.Detail, Confidence: f.Confidence, Hyp: store.HypFrom(ctx)})
	return fmt.Sprintf("fato #%d registrado", id), nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if i := strings.IndexAny(s, "\n\r"); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	const max = 240
	if len(s) > max {
		s = strings.TrimSpace(s[:max]) + "…"
	}
	return s
}
