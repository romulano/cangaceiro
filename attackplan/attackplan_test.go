package attackplan

import (
	"strings"
	"testing"

	"cangaceiro/store"
)

func TestBuildRanksRCEHigh(t *testing.T) {
	caps := []store.Capability{
		{Kind: "rce", Target: "10.0.0.5", Summary: "exec via upload"},
		{Kind: "ssrf", Target: "https://alvo/fetch", Summary: "fetch interno"},
	}
	assets := []store.Asset{
		{Type: "host", Value: "10.0.0.5"},
		{Type: "host", Value: "10.1.2.3"},
	}
	p := Build("capturar a flag", assets, caps, nil, nil)
	if len(p.Moves) == 0 {
		t.Fatal("esperava moves")
	}
	// o primeiro move deve vir de uma primitiva forte (rce), não da superfície
	top := p.Moves[0]
	if top.Kind != "rce" {
		t.Errorf("esperava rce no topo, veio %q (score %d): %s", top.Kind, top.Score, top.Objective)
	}
	// o move de "ler a flag" casa com o goal e deve pontuar alto
	if !strings.Contains(strings.ToLower(top.Objective), "flag") {
		t.Errorf("o topo devia ser ler a flag: %s", top.Objective)
	}
}

func TestReachInternalViaSSRF(t *testing.T) {
	caps := []store.Capability{{Kind: "ssrf", Target: "https://alvo/fetch"}}
	assets := []store.Asset{{Type: "host", Value: "10.0.0.9"}}
	p := Build("", assets, caps, nil, nil)
	if len(p.Reach.InternalVia) == 0 {
		t.Fatal("ssrf devia abrir alcance interno")
	}
	// o move de ssrf deve ancorar no host interno visto
	found := false
	for _, m := range p.Moves {
		if m.Kind == "ssrf" && strings.Contains(m.Objective, "10.0.0.9") {
			found = true
		}
	}
	if !found {
		t.Errorf("o move de ssrf devia referenciar o host interno: %+v", p.Moves)
	}
}

func TestUnexploitedSurface(t *testing.T) {
	assets := []store.Asset{
		{Type: "service", Value: "10.0.0.5:80/tcp", Meta: map[string]string{"product": "nginx", "version": "1.18.0"}},
	}
	p := Build("", assets, nil, nil, nil)
	found := false
	for _, m := range p.Moves {
		if m.Kind == "surface" && strings.Contains(m.Objective, "nginx 1.18.0") {
			found = true
		}
	}
	if !found {
		t.Errorf("devia sugerir checar CVE do serviço versionado: %+v", p.Moves)
	}
	if len(p.Notes) == 0 {
		t.Error("sem capacidade, devia haver nota orientando a provar uma primitiva")
	}
}

func TestEmptyGraph(t *testing.T) {
	p := Build("x", nil, nil, nil, nil)
	if len(p.Moves) != 0 {
		t.Errorf("grafo vazio não devia gerar moves: %+v", p.Moves)
	}
	if len(p.Notes) < 2 {
		t.Errorf("esperava notas sobre grafo/capacidade vazios: %+v", p.Notes)
	}
}

func TestDeterministic(t *testing.T) {
	caps := []store.Capability{{Kind: "sqli", Target: "https://alvo/api"}}
	assets := []store.Asset{{Type: "endpoint", Value: "https://alvo/login"}}
	a := Build("flag", assets, caps, nil, nil)
	b := Build("flag", assets, caps, nil, nil)
	if len(a.Moves) != len(b.Moves) {
		t.Fatal("não determinístico no número de moves")
	}
	for i := range a.Moves {
		if a.Moves[i] != b.Moves[i] {
			t.Fatalf("move %d difere entre execuções: %+v vs %+v", i, a.Moves[i], b.Moves[i])
		}
	}
}
