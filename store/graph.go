package store

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

// Hypothesis é a PROVENIÊNCIA de uma hipótese da missão: o palpite que o planner
// despachou, de ONDE ele veio (origens: objetivo, fatos, achados ou capacidades
// já registrados) e qual veredito o worker devolveu. Junto com o campo `hyp` que
// passa a marcar cada fato/achado/capacidade, fecha a cadeia
// origem → hipótese → achado para a aba Cadeia (/api/graph). Arquivo
// append-only; a última linha por id vence (atualizações de rodada/worker/veredito).
type Hypothesis struct {
	ID      string   `json:"id"`
	Time    string   `json:"time"`
	TaskID  string   `json:"task,omitempty"`
	Text    string   `json:"text"`
	Test    string   `json:"test,omitempty"`
	Round   int      `json:"round,omitempty"`
	Worker  string   `json:"worker,omitempty"`
	Verdict string   `json:"verdict,omitempty"`
	Origins []string `json:"origins,omitempty"`
}

// HypID deriva um id ESTÁVEL a partir do texto da hipótese (normalizado), para que
// o mesmo palpite, despachado em rodadas diferentes, caia sempre no mesmo nó do
// grafo (e os fatos/achados marcados com esse id liguem corretamente).
func HypID(text string) string {
	norm := strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(text))), " ")
	if norm == "" {
		return ""
	}
	sum := sha1.Sum([]byte(norm))
	return "h" + hex.EncodeToString(sum[:])[:10]
}

type ctxKeyHyp struct{}

// WithHyp carimba no ctx o id da hipótese que o worker está validando. As
// ferramentas de gravação (record_fact/record_finding/record_capability/ingest)
// leem esse id e o gravam no item — é assim que a proveniência é capturada sem
// depender de o modelo informar nada. Workers concorrentes carregam ids distintos.
func WithHyp(ctx context.Context, id string) context.Context {
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, ctxKeyHyp{}, id)
}

// HypFrom devolve o id da hipótese corrente do ctx (ou "" fora de um worker).
func HypFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(ctxKeyHyp{}).(string); ok {
		return v
	}
	return ""
}

// SaveHypothesis grava/atualiza uma hipótese (last-wins por id). Campos vazios no
// update NÃO apagam o que já havia (preserva veredito/origens entre rodadas).
func (s *Store) SaveHypothesis(h Hypothesis) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(h.ID) == "" {
		h.ID = HypID(h.Text)
	}
	if h.ID == "" {
		return ""
	}
	if h.TaskID == "" {
		h.TaskID = s.cur
	}
	if h.Time == "" {
		h.Time = time.Now().Format(time.RFC3339)
	}
	if idx, ok := s.hypByID[h.ID]; ok {
		ex := &s.hypotheses[idx]
		if strings.TrimSpace(h.Text) != "" {
			ex.Text = h.Text
		}
		if h.Test != "" {
			ex.Test = h.Test
		}
		if h.Round != 0 {
			ex.Round = h.Round
		}
		if h.Worker != "" {
			ex.Worker = h.Worker
		}
		if h.Verdict != "" {
			ex.Verdict = h.Verdict
		}
		if len(h.Origins) > 0 {
			ex.Origins = h.Origins
		}
		appendJSON(s.hypothesesF, *ex)
		return ex.ID
	}
	s.hypotheses = append(s.hypotheses, h)
	s.hypByID[h.ID] = len(s.hypotheses) - 1
	appendJSON(s.hypothesesF, h)
	return h.ID
}

// SetHypothesisVerdict anota o veredito devolvido pelo worker para a hipótese.
func (s *Store) SetHypothesisVerdict(id, verdict string) {
	if id == "" || verdict == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if idx, ok := s.hypByID[id]; ok {
		s.hypotheses[idx].Verdict = verdict
		appendJSON(s.hypothesesF, s.hypotheses[idx])
	}
}

func (s *Store) Hypotheses() []Hypothesis { return s.HypothesesFor("") }

func (s *Store) HypothesesFor(task string) []Hypothesis {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Hypothesis, 0, len(s.hypotheses))
	for _, h := range s.hypotheses {
		if task != "" && h.TaskID != task {
			continue
		}
		out = append(out, h)
	}
	return out
}

// GraphNode e GraphEdge formam o grafo tipado da proveniência de uma missão.
type GraphNode struct {
	ID      string `json:"id"`
	Type    string `json:"type"` // goal | hypothesis | fact | finding | capability
	Label   string `json:"label"`
	Status  string `json:"status,omitempty"`
	Sev     string `json:"sev,omitempty"`
	Verdict string `json:"verdict,omitempty"`
}

type GraphEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Rel  string `json:"rel"` // spawns | derived_from | yields | proves
}

type Graph struct {
	HasProvenance bool        `json:"has_provenance"`
	Nodes         []GraphNode `json:"nodes"`
	Edges         []GraphEdge `json:"edges"`
}

// BuildGraph monta o grafo origem→hipótese→achado de uma tarefa a partir do que
// está registrado: hipóteses (com suas origens) e os fatos/achados/capacidades
// marcados com o id da hipótese que os gerou (campo `hyp`). HasProvenance=false
// sinaliza missão antiga, sem o rastro — a UI avisa em vez de inventar arestas.
func (s *Store) BuildGraph(task, goalLabel string) Graph {
	hyps := s.HypothesesFor(task)
	facts := s.FactsFor(task)
	finds := s.FindingsFor(task)
	caps := s.CapabilitiesFor(task)

	hypSet := map[string]bool{}
	for _, h := range hyps {
		hypSet[h.ID] = true
	}
	factSet := map[string]bool{}
	for _, f := range facts {
		factSet[factNodeID(f.ID)] = true
	}
	findSet := map[string]bool{}
	for _, f := range finds {
		findSet[findNodeID(f.ID)] = true
	}
	capSet := map[string]bool{}
	for _, c := range caps {
		capSet[capNodeID(c.ID)] = true
	}

	hasProv := len(hyps) > 0
	g := Graph{}
	if goalLabel == "" {
		goalLabel = "objetivo"
	}
	g.Nodes = append(g.Nodes, GraphNode{ID: "goal", Type: "goal", Label: goalLabel})

	for _, h := range hyps {
		g.Nodes = append(g.Nodes, GraphNode{ID: h.ID, Type: "hypothesis", Label: h.Text, Verdict: h.Verdict})
		// Origem: o objetivo entra como "spawns" (objetivo→hipótese); fato/achado/
		// capacidade entram como "derived_from". Sem nenhuma origem válida, cai no
		// spawns do objetivo. Uma aresta por par (sem duplicar objetivo→hipótese).
		any := false
		for _, o := range h.Origins {
			id, ok := OriginNodeID(o)
			if !ok {
				continue
			}
			if id == "goal" {
				g.Edges = append(g.Edges, GraphEdge{From: "goal", To: h.ID, Rel: "spawns"})
				any = true
			} else if factSet[id] || findSet[id] || capSet[id] {
				g.Edges = append(g.Edges, GraphEdge{From: id, To: h.ID, Rel: "derived_from"})
				any = true
			}
		}
		if !any {
			g.Edges = append(g.Edges, GraphEdge{From: "goal", To: h.ID, Rel: "spawns"})
		}
	}
	for _, f := range facts {
		g.Nodes = append(g.Nodes, GraphNode{ID: factNodeID(f.ID), Type: "fact", Label: factLabel(f)})
		if f.Hyp != "" && hypSet[f.Hyp] {
			g.Edges = append(g.Edges, GraphEdge{From: f.Hyp, To: factNodeID(f.ID), Rel: "yields"})
			hasProv = true
		}
	}
	for _, f := range finds {
		g.Nodes = append(g.Nodes, GraphNode{ID: findNodeID(f.ID), Type: "finding", Label: f.Title, Sev: f.Severity})
		if f.Hyp != "" && hypSet[f.Hyp] {
			g.Edges = append(g.Edges, GraphEdge{From: f.Hyp, To: findNodeID(f.ID), Rel: "proves"})
			hasProv = true
		}
	}
	for _, c := range caps {
		g.Nodes = append(g.Nodes, GraphNode{ID: capNodeID(c.ID), Type: "capability", Label: c.Summary})
		if c.Hyp != "" && hypSet[c.Hyp] {
			g.Edges = append(g.Edges, GraphEdge{From: c.Hyp, To: capNodeID(c.ID), Rel: "proves"})
			hasProv = true
		}
	}
	g.HasProvenance = hasProv
	return g
}

func factNodeID(id int64) string { return "fato#" + strconv.FormatInt(id, 10) }
func findNodeID(id int64) string { return "achado#" + strconv.FormatInt(id, 10) }
func capNodeID(id int64) string  { return "cap#" + strconv.FormatInt(id, 10) }

func factLabel(f Fact) string {
	if s := strings.TrimSpace(f.Summary); s != "" {
		return s
	}
	return strings.TrimSpace(f.Detail)
}

// originNodeID normaliza um token de origem vindo do planner ("objetivo",
// "fato#12", "achado#3", "cap#2") para o id de nó correspondente.
func OriginNodeID(o string) (string, bool) {
	o = strings.ToLower(strings.TrimSpace(o))
	o = strings.ReplaceAll(o, " ", "")
	switch o {
	case "", "objetivo", "goal", "objetivo#0":
		return "goal", true
	}
	for _, p := range []struct{ pre, canon string }{
		{"fato#", "fato#"}, {"fact#", "fato#"},
		{"achado#", "achado#"}, {"finding#", "achado#"},
		{"cap#", "cap#"}, {"capacidade#", "cap#"}, {"capability#", "cap#"},
	} {
		if n, ok := strings.CutPrefix(o, p.pre); ok && n != "" {
			return p.canon + n, true
		}
	}
	return "", false
}
