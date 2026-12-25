package tool

import (
	"context"
	"encoding/json"
	"fmt"

	"cangaceiro/store"
)

type TrafficSearch struct{ Store *store.Store }

func (t *TrafficSearch) Name() string { return "traffic_search" }
func (t *TrafficSearch) Description() string {
	return "Pesquisa o tráfego HTTP(S) já gravado. Filtre por host e/ou por texto no corpo/URL. " +
		"Devolve um índice leve (id, método, url, status). Use traffic_get(id) para ver o conteúdo."
}
func (t *TrafficSearch) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"host":{"type":"string","description":"Filtra por host (substring)."},"contains":{"type":"string","description":"Texto a procurar na URL/corpos."},"limit":{"type":"integer","description":"Máximo de resultados (padrão 20)."}}}`)
}
func (t *TrafficSearch) Run(_ context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Host     string `json:"host"`
		Contains string `json:"contains"`
		Limit    int    `json:"limit"`
	}
	json.Unmarshal(raw, &a)
	hits := t.Store.SearchTrafficFor(t.Store.CurrentTask(), a.Host, a.Contains, a.Limit)
	type row struct {
		ID     int64  `json:"id"`
		Method string `json:"method"`
		URL    string `json:"url"`
		Status int    `json:"status"`
		Len    int    `json:"resp_len"`
	}
	out := make([]row, 0, len(hits))
	for _, h := range hits {
		out = append(out, row{h.ID, h.Method, h.URL, h.Status, h.RespLen})
	}
	b, _ := json.Marshal(map[string]any{"count": len(out), "results": out})
	return string(b), nil
}

type TrafficGet struct{ Store *store.Store }

func (t *TrafficGet) Name() string { return "traffic_get" }
func (t *TrafficGet) Description() string {
	return "Devolve a transação gravada (cabeçalhos e corpos) pelo id."
}
func (t *TrafficGet) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"id":{"type":"integer","description":"id da transação (de traffic_search)."}},"required":["id"]}`)
}
func (t *TrafficGet) Run(_ context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", err
	}
	rec, ok := t.Store.GetTrafficFor(t.Store.CurrentTask(), a.ID)
	if !ok {
		return "", fmt.Errorf("transação %d não encontrada", a.ID)
	}
	b, _ := json.MarshalIndent(rec, "", "  ")
	return string(b), nil
}

type RecordFinding struct {
	Store *store.Store
	// Escrivao recebe OBRIGATORIAMENTE todo achado crítico ou alto: quem chama é o
	// código, não o worker. nil = sem escrivão.
	Escrivao *Knowledge
}

func (t *RecordFinding) Name() string { return "record_finding" }
func (t *RecordFinding) Description() string {
	return "Registra uma vulnerabilidade/observação CONFIRMADA (com evidência reproduzível). " +
		"Use só quando você realmente disparou e obteve prova — não para suspeitas. " +
		"Achado critical ou high vai automaticamente ao ESCRIVÃO, que decide se vira conhecimento: explique em detail o MECANISMO (o que você mandou e por que funciona)."
}
func (t *RecordFinding) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{
"title":{"type":"string","description":"Título curto do achado."},
"severity":{"type":"string","description":"info | low | medium | high | critical."},
"target":{"type":"string","description":"Alvo (host/endpoint)."},
"detail":{"type":"string","description":"Descrição e impacto."},
"evidence":{"type":"string","description":"Prova: comando + trecho de requisição/resposta."}
},"required":["title","severity","detail"]}`)
}
func (t *RecordFinding) Run(ctx context.Context, raw json.RawMessage) (string, error) {
	var f struct {
		Title    string `json:"title"`
		Severity string `json:"severity"`
		Target   string `json:"target"`
		Detail   string `json:"detail"`
		Evidence string `json:"evidence"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return "", err
	}
	if f.Title == "" || f.Detail == "" {
		return "", fmt.Errorf("title e detail são obrigatórios")
	}
	achado := store.Finding{
		Title: f.Title, Severity: f.Severity, Target: f.Target, Detail: f.Detail, Evidence: f.Evidence, Hyp: store.HypFrom(ctx),
	}
	achado.ID = t.Store.SaveFinding(achado)
	out := fmt.Sprintf("achado #%d registrado: [%s] %s", achado.ID, f.Severity, f.Title)
	if msg := t.Escrivao.LavrarAchado(ctx, achado); msg != "" {
		out += "\n" + msg
	}
	return out, nil
}
