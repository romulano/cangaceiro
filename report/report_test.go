package report

import (
	"strings"
	"testing"

	"cangaceiro/store"
)

func TestMarkdownAndHTML(t *testing.T) {
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.AddAsset(store.Asset{Type: "host", Value: "10.0.0.5"})
	s.SaveFact(store.Fact{Target: "10.0.0.5", Summary: "porta 80 aberta", Confidence: "observed"})
	s.SaveFinding(store.Finding{Title: "SQLi no login", Severity: "high", Target: "10.0.0.5/login", Detail: "injeção confirmada", Evidence: "' OR 1=1-- → 200"})
	s.SaveFinding(store.Finding{Title: "Banner exposto", Severity: "low", Target: "10.0.0.5", Detail: "versão no header"})

	meta := Meta{Title: "Laudo de Teste de Penetração", Tool: "Cangaceiro", Scope: "10.0.0.0/24"}

	md := Markdown(s.Findings(), s.Facts(), s.Assets(), meta)
	if strings.Index(md, "SQLi no login") > strings.Index(md, "Banner exposto") {
		t.Error("achado high deveria aparecer antes do low")
	}
	for _, want := range []string{"10.0.0.0/24", "SQLi no login", "' OR 1=1--", "host", "Sumário executivo", "F-01"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown não contém %q", want)
		}
	}
	if strings.Contains(md, "Fatos coletados") || strings.Contains(md, "porta 80 aberta") {
		t.Error("markdown não deveria conter o apêndice de fatos")
	}

	h := HTML(s.Findings(), s.Facts(), s.Assets(), meta)
	for _, want := range []string{"cover-title", "SQLi no login", "Sumário executivo", "class=\"sev high\"", "F-01", "Apêndice A"} {
		if !strings.Contains(h, want) {
			t.Errorf("HTML não contém %q", want)
		}
	}
	if strings.Contains(h, "Fatos coletados") || strings.Contains(h, "Apêndice B") {
		t.Error("HTML não deveria conter o apêndice de fatos")
	}
	if strings.Contains(h, "%!") || strings.Contains(md, "%!") {
		t.Error("marcador de erro de formatação (%!) no laudo")
	}

	s.SaveFinding(store.Finding{Title: "XSS", Severity: "medium", Detail: "<script>alert(1)</script>", Evidence: "<img src=x onerror=1>"})
	hx := HTML(s.Findings(), s.Facts(), s.Assets(), meta)
	if strings.Contains(hx, "<script>alert(1)</script>") || strings.Contains(hx, "<img src=x onerror=1>") {
		t.Error("conteúdo com HTML deveria ser escapado")
	}
}

func TestEmptyReport(t *testing.T) {
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	meta := Meta{Scope: "alvo.lab"}
	h := HTML(s.Findings(), s.Facts(), s.Assets(), meta)
	if !strings.Contains(h, "Nenhuma vulnerabilidade") {
		t.Error("laudo vazio deveria declarar ausência de achados")
	}
	if strings.Contains(h, "%!") {
		t.Error("marcador de erro de formatação no laudo vazio")
	}
}

func TestPeriod(t *testing.T) {
	p, d := Period("2026-12-08T12:56:00Z", "2026-12-08T13:55:00Z")
	if !strings.Contains(p, "12:56") || !strings.Contains(p, "13:55") {
		t.Errorf("período inesperado: %q", p)
	}
	if d != "59 min" {
		t.Errorf("duração esperada 59 min, veio %q", d)
	}
}
