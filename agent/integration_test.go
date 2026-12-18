package agent

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"cangaceiro/integ"
	"cangaceiro/store"
)

func TestIntegrationDetectaFrameworkEConsultaAoVivo(t *testing.T) {
	var lastQuery atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/catalogo":
			w.Write([]byte(store.IntegrationExampleCatalog))
		case "/itens":
			lastQuery.Store(r.URL.RawQuery)
			w.Write([]byte(store.IntegrationExampleItems))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	db, err := store.OpenDB(filepath.Join(dir, "cangaceiro.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	is, _ := store.OpenIntegrations(db)
	hub := integ.New(is)
	ctx := context.Background()
	if _, err := hub.Connect(ctx, integ.ConnectReq{URL: srv.URL}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	m := &Mission{Store: st, Integrations: hub, Out: &out}

	if b := m.integrationDetectedBrief(ctx); b != "" {
		t.Fatalf("sem fatos não devia haver brief: %q", b)
	}
	st.SaveFact(store.Fact{Target: "https://alvo", Summary: "página de erro do Laravel v13.48.0 com cookie laravel_session", Confidence: "alta"})
	b := m.integrationDetectedBrief(ctx)
	if !strings.Contains(b, "laravel (versão: 13.48.0)") || !strings.Contains(b, "FailOnUnknownFields") {
		t.Fatalf("brief do planejador:\n%s", b)
	}
	if q, _ := lastQuery.Load().(string); !strings.Contains(q, "framework=laravel") || !strings.Contains(q, "framework-version=13.48.0") {
		t.Fatalf("o sistema integrado devia ser consultado com framework e versão detectados, veio %q", q)
	}
	m.integrationDetectedBrief(ctx)
	if n := strings.Count(out.String(), "[integração]"); n != 1 {
		t.Fatalf("aviso ao operador devia sair 1 vez, saiu %d:\n%s", n, out.String())
	}

	id := store.IntegrationItemID("cve-php", "20261217-225444/91190c6677d03071")
	if got := m.integrationForHyp(ctx, "mass assignment via query string em FormRequest do laravel"); len(got) == 0 || !strings.Contains(got[0], id) {
		t.Fatalf("integrationForHyp por framework: %v", got)
	}
	if got := m.integrationForHyp(ctx, "testar item "+id+" no endpoint de perfil"); len(got) != 1 {
		t.Fatalf("integrationForHyp por id: %v", got)
	}
	if !strings.Contains(m.capabilities(store.SkillPlanner), "INTEGRAÇÕES") || !strings.Contains(m.capabilities(store.SkillWorker), "framework_intel") {
		t.Fatal("capabilities sem o catálogo (planner) ou a dica da ferramenta (worker)")
	}

	// sistema integrado cai no meio da missão: o plano segue, o operador é avisado uma vez
	srv.Close()
	st.SaveFact(store.Fact{Summary: "confirmado laravel 13.47.2 em outro host"})
	m2 := &Mission{Store: st, Integrations: integ.New(is), Out: &out}
	m2.integrationDetectedBrief(ctx)
	m2.integrationDetectedBrief(ctx)
	if n := strings.Count(out.String(), "indisponível"); n != 1 {
		t.Fatalf("aviso de indisponível devia sair 1 vez, saiu %d:\n%s", n, out.String())
	}
}
