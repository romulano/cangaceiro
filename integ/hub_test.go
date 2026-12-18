package integ

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"cangaceiro/store"
)

// fakeContract implementa o contrato v1 e IGNORA os filtros (devolve tudo), para provar
// que o cangaceiro filtra do lado dele.
func fakeContract(t *testing.T, token string, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	items := strings.Replace(store.IntegrationExampleItems, `"itens": [`, `"itens": [
    {"id_externo":"velho","titulo":"Só no laravel 11","tags":{"framework-version":"11.x"},"severidade":"critico"},
    {"id_externo":"refutado","titulo":"Derrubado","situacao":"REFUTADO","severidade":"critico"},`, 1)
	mux := http.NewServeMux()
	auth := func(w http.ResponseWriter, r *http.Request) bool {
		if token != "" && r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "nao", 401)
			return false
		}
		return true
	}
	mux.HandleFunc("/api/cangaceiro/catalogo", func(w http.ResponseWriter, r *http.Request) {
		if auth(w, r) {
			w.Write([]byte(store.IntegrationExampleCatalog))
		}
	})
	mux.HandleFunc("/api/cangaceiro/itens", func(w http.ResponseWriter, r *http.Request) {
		if auth(w, r) {
			hits.Add(1)
			w.Write([]byte(items))
		}
	})
	mux.HandleFunc("/api/cangaceiro/itens/", func(w http.ResponseWriter, r *http.Request) {
		if auth(w, r) {
			if strings.HasSuffix(r.URL.Path, "/fora-da-lista") {
				w.Write([]byte(`{"cangaceiro_integracao":"1","tags_padrao":{"framework":"laravel"},"item":{"id_externo":"fora-da-lista","titulo":"Item buscado direto","sinal_externo":"x"}}`))
				return
			}
			http.NotFound(w, r)
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<!DOCTYPE html><html>interface</html>"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func newHub(t *testing.T) *Hub {
	t.Helper()
	db, err := store.OpenDB(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	st, err := store.OpenIntegrations(db)
	if err != nil {
		t.Fatal(err)
	}
	return New(st)
}

func TestConnectELookupAoVivo(t *testing.T) {
	var hits atomic.Int32
	srv := fakeContract(t, "segredo", &hits)
	h := newHub(t)
	ctx := context.Background()

	if _, err := h.Connect(ctx, ConnectReq{URL: srv.URL + "/#/rodada/persistente/x"}); err == nil || !strings.Contains(err.Error(), "HTML") {
		t.Fatalf("URL da interface devia ser recusada com dica de HTML, veio %v", err)
	}
	if _, err := h.Connect(ctx, ConnectReq{URL: srv.URL + "/api/cangaceiro"}); err == nil || !strings.Contains(err.Error(), "token") {
		t.Fatalf("sem token devia falhar com 401, veio %v", err)
	}
	if _, err := h.Connect(ctx, ConnectReq{URL: "ftp://x"}); err == nil {
		t.Fatal("esquema não-http devia falhar")
	}
	c, err := h.Connect(ctx, ConnectReq{URL: srv.URL + "/api/cangaceiro/", Token: "segredo"})
	if err != nil {
		t.Fatal(err)
	}
	if c.ID != "cve-php" || c.Name != "cve-php (auditoria de código PHP)" || c.URL != srv.URL+"/api/cangaceiro" || !c.LastOK || len(c.Catalog) != 1 {
		t.Fatalf("conexão: %+v", c)
	}
	if !h.Active() || !strings.Contains(h.CatalogText(), "laravel (php): 50 item(ns)") {
		t.Fatalf("catálogo: %s", h.CatalogText())
	}

	// o servidor devolve tudo; o cangaceiro filtra versão e refutados
	items, warns := h.Lookup(ctx, store.IntegrationQuery{Framework: "laravel", FrameworkVersion: "13.48.0"})
	if len(warns) != 0 || len(items) != 1 || !strings.Contains(items[0].Title, "FailOnUnknownFields") || items[0].SourceID != "cve-php" {
		t.Fatalf("lookup 13.48.0: %+v %v", items, warns)
	}
	if items, _ := h.Lookup(ctx, store.IntegrationQuery{Framework: "laravel", FrameworkVersion: "11.2"}); len(items) != 1 || items[0].ExternalID != "velho" {
		t.Fatalf("lookup 11.2: %+v", items)
	}
	// cache: a mesma consulta não vai de novo à rede
	before := hits.Load()
	h.Lookup(ctx, store.IntegrationQuery{Framework: "laravel", FrameworkVersion: "13.48.0"})
	if hits.Load() != before {
		t.Fatal("consulta repetida dentro do TTL devia vir do cache")
	}
	// framework fora do catálogo: nem pergunta
	if items, _ := h.Lookup(ctx, store.IntegrationQuery{Framework: "django"}); len(items) != 0 || hits.Load() != before {
		t.Fatal("framework fora do catálogo não devia consultar")
	}

	// get: pelo id curto (visto) e direto no servidor por <conexão>:<id_externo>
	got, err := h.Get(ctx, items[0].ID)
	if err != nil || got.ExternalID != items[0].ExternalID {
		t.Fatalf("get por id visto: %+v %v", got, err)
	}
	got, err = h.Get(ctx, "cve-php:fora-da-lista")
	if err != nil || got.Title != "Item buscado direto" || got.Tags.Framework != "laravel" {
		t.Fatalf("get remoto: %+v %v", got, err)
	}
	if _, err := h.Get(ctx, "cve-php:nao-existe"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("get inexistente: %v", err)
	}

	// reconectar a mesma URL sem token mantém o token salvo
	if _, err := h.Connect(ctx, ConnectReq{URL: srv.URL + "/api/cangaceiro"}); err != nil {
		t.Fatalf("reconectar sem redigitar o token: %v", err)
	}

	// sistema fora do ar: aviso, sem derrubar a consulta
	srv.Close()
	h.dropCache("cve-php")
	items, warns = h.Lookup(ctx, store.IntegrationQuery{Framework: "laravel"})
	if len(items) != 0 || len(warns) != 1 || !strings.Contains(warns[0], "indisponível") {
		t.Fatalf("fora do ar: %+v %v", items, warns)
	}
	if c, _ := h.Store.Get("cve-php"); c.LastOK {
		t.Fatal("status devia registrar a falha")
	}
	if err := h.Refresh(ctx, "cve-php"); err == nil {
		t.Fatal("refresh com servidor fora devia falhar")
	}

	// desligada: some do catálogo
	h.Store.SetEnabled("cve-php", false)
	if h.Active() {
		t.Fatal("conexão desligada não pode alimentar o agente")
	}
}

func TestSetAuth(t *testing.T) {
	for tok, want := range map[string][2]string{
		"abc":              {"Authorization", "Bearer abc"},
		"Bearer xyz":       {"Authorization", "Bearer xyz"},
		"Basic dTpw":       {"Authorization", "Basic dTpw"},
		"X-Api-Key: k123":  {"X-Api-Key", "k123"},
		"Authorization: T": {"Authorization", "T"},
	} {
		r, _ := http.NewRequest("GET", "http://x", nil)
		setAuth(r, tok)
		if r.Header.Get(want[0]) != want[1] {
			t.Errorf("setAuth(%q): %s=%q", tok, want[0], r.Header.Get(want[0]))
		}
	}
}

// Modo documento único: a URL devolve o envelope inteiro (como o cve-php em
// /api/integracao/laudos), sem /catalogo nem /itens. O cangaceiro deriva o catálogo,
// baixa no máximo 1x por TTL (por conexão, não por consulta) e filtra localmente.
func TestModoDocumentoUnico(t *testing.T) {
	var hits atomic.Int32
	doc := strings.Replace(store.IntegrationExampleItems, `"itens": [`, `"modo": "mesclar",
  "itens": [
    {"id_externo":"v1344","titulo":"Só na 13.44.1","tags":{"framework-version":">=13.44.1 <=13.44.1"},"severidade":"medio","situacao":"COMPROVADO"},
    {"id_externo":"cand","titulo":"Candidata","situacao":"CVE_CANDIDATA","severidade":"baixo"},
    {"id_externo":"ref","titulo":"Refutado","situacao":"REFUTADO","severidade":"critico"},`, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/integracao/laudos", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(doc))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		w.Write([]byte(`{"erro": "não encontrado"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	h := newHub(t)
	ctx := context.Background()

	if _, err := h.Connect(ctx, ConnectReq{URL: srv.URL + "/api/nada"}); err == nil {
		t.Fatal("URL sem documento nem rotas devia falhar")
	}
	c, err := h.Connect(ctx, ConnectReq{URL: srv.URL + "/api/integracao/laudos"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != store.IntegrationModeDocument || len(c.Catalog) != 1 || c.Catalog[0].Count != 3 || !strings.Contains(c.LastStatus, "documento único") {
		t.Fatalf("conexão documento: %+v", c)
	}
	if c.Catalog[0].BySeverity["critico"] != 0 {
		t.Fatal("refutado não pode entrar no catálogo")
	}
	n := hits.Load()
	// várias consultas diferentes dentro do TTL: nenhuma nova ida à rede (o connect já deixou em cache)
	a, _ := h.Lookup(ctx, store.IntegrationQuery{Framework: "laravel", FrameworkVersion: "13.48.0"})
	b, _ := h.Lookup(ctx, store.IntegrationQuery{Framework: "laravel", FrameworkVersion: "13.44.1"})
	all, _ := h.Lookup(ctx, store.IntegrationQuery{Framework: "laravel"})
	if hits.Load() != n {
		t.Fatalf("modo documento devia reaproveitar o documento por TTL: %d idas extras", hits.Load()-n)
	}
	if len(a) != 2 || len(b) != 3 || len(all) != 3 { // a faixa de tags_padrao (>=13.40 <=13.48.0) cobre 13.44.1
		t.Fatalf("filtro local: 13.48.0=%d 13.44.1=%d todos=%d", len(a), len(b), len(all))
	}
	if all[0].ExternalID != "cand" {
		t.Fatalf("CVE_CANDIDATA devia vir primeiro, veio %s", all[0].ExternalID)
	}
	if got, err := h.Get(ctx, "cve-php:v1344"); err != nil || got.Title != "Só na 13.44.1" {
		t.Fatalf("get no documento: %+v %v", got, err)
	}
	// expira o cache: a próxima consulta busca o documento de novo (ao vivo)
	h.dropCache(c.ID)
	h.Lookup(ctx, store.IntegrationQuery{Framework: "laravel"})
	if hits.Load() != n+1 {
		t.Fatalf("depois do TTL devia buscar de novo: %d", hits.Load()-n)
	}
	if err := h.Refresh(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := h.Store.Get(c.ID); got.Mode != store.IntegrationModeDocument || !got.LastOK {
		t.Fatalf("refresh manteve o modo? %+v", got)
	}
}
