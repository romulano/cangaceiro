package tool

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"cangaceiro/integ"
	"cangaceiro/store"
)

func TestFrameworkIntelToolAoVivo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/catalogo":
			w.Write([]byte(store.IntegrationExampleCatalog))
		case "/itens":
			w.Write([]byte(store.IntegrationExampleItems))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	db, err := store.OpenDB(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st, _ := store.OpenIntegrations(db)
	hub := integ.New(st)
	if _, err := hub.Connect(context.Background(), integ.ConnectReq{URL: srv.URL}); err != nil {
		t.Fatal(err)
	}
	ft := &FrameworkIntel{Hub: hub}
	run := func(args string) string {
		t.Helper()
		out, err := ft.Run(context.Background(), json.RawMessage(args))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if out := run(`{"action":"catalog"}`); !strings.Contains(out, "laravel (php)") {
		t.Fatalf("catalog: %s", out)
	}
	out := run(`{"action":"lookup","framework":"laravel","framework_version":"13.48.0","local":"query"}`)
	if !strings.Contains(out, "1 item(ns) casam") || !strings.Contains(out, "FailOnUnknownFields") {
		t.Fatalf("lookup: %s", out)
	}
	id := store.IntegrationItemID("cve-php", "20261217-225444/91190c6677d03071")
	if !strings.Contains(out, id) {
		t.Fatalf("lookup sem o id curto %s: %s", id, out)
	}
	if out := run(`{"action":"lookup","framework":"laravel","framework_version":"11.0.0"}`); !strings.Contains(out, "OUTRAS versões") {
		t.Fatalf("lookup fora da faixa devia avisar das outras versões: %s", out)
	}
	if out := run(`{"action":"lookup"}`); !strings.Contains(out, "informe ao menos") {
		t.Fatalf("lookup vazio: %s", out)
	}
	if out := run(`{"action":"get","id":"` + id + `"}`); !strings.Contains(out, "Sinal externo (caixa-preta)") || !strings.Contains(out, "Pré-condição") {
		t.Fatalf("get: %s", out)
	}
	srv.Close()
	if out := run(`{"action":"lookup","framework":"laravel","query":"outra coisa"}`); !strings.Contains(out, "indisponível") {
		t.Fatalf("fora do ar devia avisar: %s", out)
	}
}
