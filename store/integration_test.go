package store

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestVersionMatches(t *testing.T) {
	cases := []struct {
		c, v string
		want bool
	}{
		{"", "13.48.0", true},
		{"*", "1.0", true},
		{">=13.40 <=13.48.0", "13.48.0", true},
		{">=13.40 <=13.48.0", "13.48.1", false},
		{">=13.40 <=13.48.0", "13.39.9", false},
		{">=13.40, <13.49", "13.45.2", true},
		{">= 13.40 < 13.49", "13.49.0", false},
		{">=13.40 <13.49", "13", true},    // versão parcial: a série 13 cruza a faixa
		{">=13.40 <13.49", "12", false},   // série 12 não cruza
		{">=13.40 <13.49", "13.3", false}, // 13.3.x < 13.40
		{"13.48.0", "13.48.0", true},
		{"13.48.0", "13.48.1", false},
		{"13", "13.1.9", true},
		{"13.x", "14.0.0", false},
		{"^13.4", "13.99.0", true},
		{"^13.4", "14.0.0", false},
		{"^0.4.2", "0.4.9", true},
		{"^0.4.2", "0.5.0", false},
		{"~8.2", "8.2.30", true},
		{"~8.2", "8.3.0", false},
		{">=8.2", "v8.3.1", true},
		{">=8.2", "8.1", false},
		{"<=13.48", "13.48.7", true},
		{"<=13.48", "13.49.0", false},
		{">13", "13.9.9", false},
		{">13", "14.0.0", true},
		{"13.0 - 13.48", "13.20.0", true},
		{"13.0 - 13.48", "13.49.0", false},
		{"<11 || >=13.40", "10.5", true},
		{"<11 || >=13.40", "12.0.0", false},
		{"<11 || >=13.40", "13.41", true},
		{"lixo sem versao", "13", true}, // ilegível: não descarta
		{">=13.40", "", true},           // versão desconhecida: não descarta
	}
	for _, c := range cases {
		if got := VersionMatches(c.c, c.v); got != c.want {
			t.Errorf("VersionMatches(%q, %q) = %v, quero %v", c.c, c.v, got, c.want)
		}
	}
}

func exampleItems(t *testing.T) IntegrationResponse {
	t.Helper()
	var r IntegrationResponse
	if err := json.Unmarshal([]byte(IntegrationExampleItems), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestIntegrationItemPrepareEMatch(t *testing.T) {
	r := exampleItems(t)
	it := r.Items[0]
	it.Prepare("cve-php", r.DefaultTags)
	if it.Tags.Framework != "laravel" || it.Tags.LanguageVersion != ">=8.2" || it.SourceID != "cve-php" || len(it.ID) != 10 {
		t.Fatalf("prepare: %+v", it)
	}
	if it.ID != IntegrationItemID("cve-php", it.ExternalID) {
		t.Fatal("id curto não é estável")
	}
	cases := []struct {
		q    IntegrationQuery
		want bool
	}{
		{IntegrationQuery{Framework: "Laravel", FrameworkVersion: "13.48.0"}, true},
		{IntegrationQuery{Framework: "laravel/framework", FrameworkVersion: "13"}, true},
		{IntegrationQuery{Framework: "laravel", FrameworkVersion: "13.49.0"}, false},
		{IntegrationQuery{Framework: "laravel", Local: "cookie"}, false},
		{IntegrationQuery{Framework: "laravel", Local: "query"}, true},
		{IntegrationQuery{Language: "php", LanguageVersion: "8.1"}, false},
		{IntegrationQuery{Language: "php", Text: "query string"}, true},
		{IntegrationQuery{Framework: "django"}, false},
	}
	for _, c := range cases {
		if got, _ := c.q.Match(&it); got != c.want {
			t.Errorf("Match(%+v) = %v, quero %v", c.q, got, c.want)
		}
	}
	ref := it
	ref.Status = normStatus("refutado por execucao")
	if ok, _ := (IntegrationQuery{Framework: "laravel"}).Match(&ref); ok {
		t.Fatal("refutado não pode casar por padrão")
	}
	if ok, _ := (IntegrationQuery{Framework: "laravel", IncludeRefuted: true}).Match(&ref); !ok {
		t.Fatal("IncludeRefuted devia casar")
	}
	p := IntegrationQuery{Framework: "Laravel", FrameworkVersion: "13.48.0", Local: "Query", IncludeRefuted: true}.Params()
	if p["framework"] != "laravel" || p["framework-version"] != "13.48.0" || p["local"] != "query" || p["incluir_refutados"] != "1" || len(p) != 4 {
		t.Fatalf("params: %v", p)
	}
}

func TestIntegrationTagsAliases(t *testing.T) {
	var it IntegrationItem
	json.Unmarshal([]byte(`{"titulo":"A","tags":{"lingagem":"PHP","framework_version":"^13","local":"requests, headers","driver":"redis"},"severidade":"high","situacao":"comprovado"}`), &it)
	it.Prepare("x", IntegrationTags{})
	if it.Tags.Language != "php" || it.Tags.FrameworkVersion != "^13" || len(it.Tags.Local) != 2 || it.Tags.Extra["driver"] != "redis" || it.Severity != "alto" || it.Status != "COMPROVADO" || it.ExternalID == "" {
		t.Fatalf("aliases/normalização: %+v", it)
	}
	// item de outro framework não herda a faixa de versão do framework padrão
	var other IntegrationItem
	json.Unmarshal([]byte(`{"titulo":"B","tags":{"framework":"express"}}`), &other)
	other.Prepare("x", IntegrationTags{Framework: "laravel", FrameworkVersion: ">=13"})
	if other.Tags.FrameworkVersion != "" {
		t.Fatalf("herdou versão alheia: %q", other.Tags.FrameworkVersion)
	}
}

func TestIntegrationConexoesPersistem(t *testing.T) {
	dir := t.TempDir()
	db := openTestDB(t, dir)
	is, err := OpenIntegrations(db)
	if err != nil {
		t.Fatal(err)
	}
	var cat IntegrationResponse
	json.Unmarshal([]byte(IntegrationExampleCatalog), &cat)
	c, err := is.Save(IntegrationConn{ID: "cve-php", Name: "cve-php", URL: "http://127.0.0.1:8791/api/cangaceiro", Token: "seg", Catalog: NormalizeCatalog(cat.Catalog, "cve-php")})
	if err != nil || !c.Enabled || !c.HasToken {
		t.Fatalf("save: %+v %v", c, err)
	}
	is.SetEnabled("cve-php", false)
	is.SetStatus("cve-php", false, "erro: x", nil, nil)
	db.Close()

	db = openTestDB(t, dir)
	defer db.Close()
	is, _ = OpenIntegrations(db)
	got, ok := is.Get("cve-php")
	if !ok || got.Token != "seg" || got.Enabled || got.LastOK || got.LastStatus != "erro: x" || len(got.Catalog) != 1 || got.Catalog[0].Sources[0] != "cve-php" {
		t.Fatalf("após reabrir: %+v", got)
	}
	if _, ok := is.FindByURL("http://127.0.0.1:8791/api/cangaceiro"); !ok {
		t.Fatal("FindByURL")
	}
	if len(is.Enabled()) != 0 {
		t.Fatal("desligada não pode aparecer em Enabled")
	}
	b, _ := json.Marshal(is.List())
	if strings.Contains(string(b), "seg") {
		t.Fatal("token vazou na listagem")
	}
	if !is.Delete("cve-php") || len(is.List()) != 0 {
		t.Fatal("Delete")
	}
}

func TestIntegrationCatalogoEDetect(t *testing.T) {
	a := NormalizeCatalog([]IntegrationCatalogEntry{{Framework: "Laravel", Language: "php", Versions: []string{"13.48.0"}, Count: 50, BySeverity: map[string]int{"high": 14}}, {}}, "cve-php")
	b := NormalizeCatalog([]IntegrationCatalogEntry{{Framework: "laravel", Versions: []string{"12.x"}, Count: 3}, {Language: "php", Count: 2}}, "outro")
	if len(a) != 1 {
		t.Fatalf("linha sem nome devia sair: %+v", a)
	}
	cat := MergeCatalogs(a, b)
	if len(cat) != 2 || cat[0].Count != 53 || len(cat[0].Versions) != 2 || len(cat[0].Sources) != 2 || cat[0].BySeverity["alto"] != 14 {
		t.Fatalf("merge: %+v", cat)
	}
	txt := CatalogText(cat)
	if !strings.Contains(txt, "laravel (php): 53 item(ns) · alto 14") || !strings.Contains(txt, "php (linguagem)") {
		t.Fatalf("texto:\n%s", txt)
	}
	d := DetectIn("Set-Cookie: laravel_session=eyJ; erro mostra Laravel v13.48.0 (PHP 8.3.1)", cat)
	if len(d) != 2 || d[0].Name != "laravel" || d[0].Version != "13.48.0" || d[1].Name != "php" || d[1].Version != "8.3.1" {
		t.Fatalf("detect: %+v", d)
	}
	if d := DetectIn("nginx com app node", cat); len(d) != 0 {
		t.Fatalf("falso positivo: %+v", d)
	}
}
