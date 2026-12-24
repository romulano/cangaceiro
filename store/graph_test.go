package store

import (
	"testing"
)

func edgeExists(g Graph, from, to, rel string) bool {
	for _, e := range g.Edges {
		if e.From == from && e.To == to && e.Rel == rel {
			return true
		}
	}
	return false
}

func nodeByID(g Graph, id string) (GraphNode, bool) {
	for _, n := range g.Nodes {
		if n.ID == id {
			return n, true
		}
	}
	return GraphNode{}, false
}

func TestHypIDStable(t *testing.T) {
	a := HypID("  Token de portador SOBREVIVE à revogação ")
	b := HypID("token de portador sobrevive à revogação")
	if a == "" || a != b {
		t.Fatalf("HypID deveria ser estável/normalizado: %q vs %q", a, b)
	}
	if HypID("") != "" {
		t.Fatalf("HypID(\"\") deveria ser vazio")
	}
}

func TestOriginNodeID(t *testing.T) {
	cases := map[string]string{
		"objetivo": "goal", "goal": "goal", "": "goal",
		"fato#12": "fato#12", "fact#12": "fato#12",
		"achado#3": "achado#3", "finding#3": "achado#3",
		"cap#2": "cap#2", "capacidade#2": "cap#2", "CAP#2": "cap#2",
		" fato # 7 ": "fato#7",
	}
	for in, want := range cases {
		got, ok := OriginNodeID(in)
		if !ok || got != want {
			t.Errorf("OriginNodeID(%q) = %q,%v; quer %q", in, got, ok, want)
		}
	}
	if _, ok := OriginNodeID("lixo"); ok {
		t.Errorf("OriginNodeID(lixo) deveria falhar")
	}
}

func TestSaveHypothesisLastWins(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetCurrentTask("t1")
	id := s.SaveHypothesis(Hypothesis{Text: "hip A", Test: "teste 1", Round: 1, Worker: "w1"})
	if id == "" {
		t.Fatal("id vazio")
	}
	// Update: veredito chega depois; texto vazio não apaga o texto anterior.
	s.SaveHypothesis(Hypothesis{ID: id, Round: 2, Worker: "w2"})
	s.SetHypothesisVerdict(id, "confirmada")
	hs := s.HypothesesFor("t1")
	if len(hs) != 1 {
		t.Fatalf("esperava 1 hipótese (last-wins por id), veio %d", len(hs))
	}
	h := hs[0]
	if h.Text != "hip A" || h.Round != 2 || h.Worker != "w2" || h.Verdict != "confirmada" {
		t.Fatalf("merge errado: %+v", h)
	}
}

func TestBuildGraphProvenance(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetCurrentTask("t1")

	factID := s.SaveFact(Fact{Target: "x", Summary: "nonce emitido"})
	hA := s.SaveHypothesis(Hypothesis{Text: "nonce reutilizável", Origins: []string{"objetivo"}})
	hB := s.SaveHypothesis(Hypothesis{Text: "token sobrevive à revogação", Origins: []string{factNodeID(factID)}})

	// Fato e achado marcados com a hipótese que os gerou.
	s.SaveFact(Fact{Target: "y", Summary: "token ainda baixa após saída", Hyp: hB})
	fID := s.SaveFinding(Finding{Title: "autorização obsoleta", Severity: "high", Target: "y", Hyp: hB})
	cID := s.SaveCapability(Capability{Kind: "authz-bypass", Summary: "baixo pedido sem sessão", Hyp: hB})

	g := s.BuildGraph("t1", "capturar a flag")
	if !g.HasProvenance {
		t.Fatal("has_provenance deveria ser true")
	}
	if n, ok := nodeByID(g, "goal"); !ok || n.Label != "capturar a flag" {
		t.Fatalf("nó objetivo com rótulo errado: %+v ok=%v", n, ok)
	}
	// hA nasce do objetivo (spawns); hB deriva do fato (derived_from).
	if !edgeExists(g, "goal", hA, "spawns") {
		t.Error("faltou goal→hA spawns")
	}
	// Objetivo→hipótese é só spawns — nunca derived_from (sem aresta duplicada).
	if edgeExists(g, "goal", hA, "derived_from") {
		t.Error("goal→hA não deveria existir como derived_from (duplicata)")
	}
	// hB tem origem em fato, logo NÃO deve ganhar o spawns de fallback do objetivo.
	if edgeExists(g, "goal", hB, "spawns") {
		t.Error("hB tem origem real (fato); não deveria ter spawns do objetivo")
	}
	if !edgeExists(g, factNodeID(factID), hB, "derived_from") {
		t.Error("faltou fato→hB derived_from")
	}
	// hB rende fato (yields) e prova achado + capacidade (proves).
	if !edgeExists(g, hB, findNodeID(fID), "proves") {
		t.Error("faltou hB→achado proves")
	}
	if !edgeExists(g, hB, capNodeID(cID), "proves") {
		t.Error("faltou hB→capacidade proves")
	}
	yields := false
	for _, e := range g.Edges {
		if e.From == hB && e.Rel == "yields" {
			yields = true
		}
	}
	if !yields {
		t.Error("faltou hB→fato yields")
	}
}

func TestBuildGraphSemProvenancia(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetCurrentTask("velha")
	s.SaveFinding(Finding{Title: "achado antigo", Severity: "low"}) // sem Hyp, sem hipóteses
	g := s.BuildGraph("velha", "")
	if g.HasProvenance {
		t.Fatal("missão sem hipóteses/hyp deveria ter has_provenance=false")
	}
}

func TestPurgeRemovesHypotheses(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.SetCurrentTask("t1")
	s.SaveHypothesis(Hypothesis{Text: "a"})
	s.SetCurrentTask("t2")
	s.SaveHypothesis(Hypothesis{Text: "b"})
	if err := s.PurgeTask("t1"); err != nil {
		t.Fatal(err)
	}
	if len(s.HypothesesFor("t1")) != 0 {
		t.Error("t1 deveria ter sido purgada")
	}
	if len(s.HypothesesFor("t2")) != 1 {
		t.Error("t2 deveria permanecer")
	}
	s.Close()
	// Reabre: a reescrita atômica deve ter persistido só t2.
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if len(s2.HypothesesFor("t1")) != 0 || len(s2.HypothesesFor("t2")) != 1 {
		t.Errorf("após reabrir: t1=%d t2=%d", len(s2.HypothesesFor("t1")), len(s2.HypothesesFor("t2")))
	}
}
