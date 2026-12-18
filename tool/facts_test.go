package tool

import (
	"context"
	"encoding/json"
	"testing"

	"cangaceiro/store"
)

func factTool(t *testing.T) *RecordFact {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	return &RecordFact{Store: st}
}

func TestRecordFact_SummaryOK(t *testing.T) {
	ft := factTool(t)
	if _, err := ft.Run(context.Background(), json.RawMessage(`{"target":"x","summary":"porta 80 aberta"}`)); err != nil {
		t.Fatalf("summary presente deveria registrar; err=%v", err)
	}
}

func TestRecordFact_DerivesSummaryFromDetail(t *testing.T) {
	ft := factTool(t)
	raw := json.RawMessage(`{"target":"http://alvo/x","detail":"O token antigo continua válido após novo login.\nmais contexto"}`)
	if _, err := ft.Run(context.Background(), raw); err != nil {
		t.Fatalf("sem summary mas com detail não deveria falhar; err=%v", err)
	}
}

func TestRecordFact_AcceptsAlias(t *testing.T) {
	ft := factTool(t)
	if _, err := ft.Run(context.Background(), json.RawMessage(`{"note":"BOLA confirmado em /api/pessoa"}`)); err != nil {
		t.Fatalf("alias 'note' deveria ser aceito; err=%v", err)
	}
}

func TestRecordFact_EmptyStillErrors(t *testing.T) {
	ft := factTool(t)
	if _, err := ft.Run(context.Background(), json.RawMessage(`{"target":"x"}`)); err == nil {
		t.Fatalf("sem summary/detail/alias deveria falhar")
	}
}
