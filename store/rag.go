package store

import (
	"context"
	"database/sql"
	"sort"
	"strconv"
	"strings"
)

// Categorias com que cada base entra na Gaiola (a RAG). São nomes RESERVADOS: uma
// tag livre com o mesmo nome não é enviada, para não furar o filtro da busca.
const (
	RagConhecimento = "conhecimento"
	RagExperiencia  = "experiencia"
	RagFato         = "fato"
	RagAchado       = "achado"

	RagIntel        = "intel"
	RagIntelKEV     = "intel-kev"
	RagIntelExploit = "intel-exploit"
	RagIntelAviso   = "intel-aviso"
)

// RagConsulta é um pedido de busca. Missao é preenchida pelo CÓDIGO (tarefa em curso),
// nunca pelo LLM: vazia busca na base; preenchida busca só dentro daquela missão.
type RagConsulta struct {
	Texto      string
	Categorias []string
	Missao     string
	Limite     int
	SoTextual  bool // só palavra exata (identificador como CVE-2026-1234)
	// SoRelevante descarta o que ficou abaixo da similaridade mínima da coleção,
	// mesmo que a busca textual o tenha trazido (uso: injeção automática no prompt).
	SoRelevante bool
}

// Rag é a Gaiola. Para conhecimento, experiência e inteligência ela é a ÚNICA base: os
// stores guardam em memória o que leram dela. Para fatos e achados é um espelho de busca.
// Buscar devolve ids externos ("conhecimento:<id>") por relevância; erro = Gaiola fora,
// e quem chama procura no que já está em memória.
type Rag interface {
	Buscar(ctx context.Context, c RagConsulta) ([]string, error)
	// Anotar registra que o item mudou (v == nil: foi apagado). Não espera a rede.
	Anotar(idExterno string, v any)
	// Avisar sinaliza que um espelho (fato, achado) mudou. Não bloqueia.
	Avisar()
}

func avisarRag(r Rag) {
	if r != nil {
		r.Avisar()
	}
}

func idRag(prefixo, idExterno string) (string, bool) {
	return strings.CutPrefix(idExterno, prefixo+":")
}

func categoriaRag(base, domain string) []string {
	if d := strings.ToLower(strings.TrimSpace(domain)); d != "" {
		return []string{base + ":" + d}
	}
	return []string{base}
}

// UseRag liga a busca na Gaiola. Chamar antes de usar o store.
func (ks *KnowledgeStore) UseRag(r Rag) { ks.rag = r }

// UseRag liga a busca na Gaiola. Chamar antes de usar o store.
func (es *ExperienceStore) UseRag(r Rag) { es.rag = r }

// UseRag liga a busca por missão na Gaiola. Chamar antes de usar o store.
func (s *Store) UseRag(r Rag) { s.rag = r }

// Carregar troca o conteúdo em memória pelo que veio da Gaiola.
func (ks *KnowledgeStore) Carregar(itens []Knowledge) {
	sort.SliceStable(itens, func(i, j int) bool { return itens[i].Created < itens[j].Created })
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.items = nil
	for i := range itens {
		ks.items = append(ks.items, &itens[i])
	}
}

// Carregar troca o conteúdo em memória pelo que veio da Gaiola.
func (es *ExperienceStore) Carregar(itens []Experience) {
	sort.SliceStable(itens, func(i, j int) bool { return itens[i].Created < itens[j].Created })
	es.mu.Lock()
	defer es.mu.Unlock()
	es.items = nil
	for i := range itens {
		es.items = append(es.items, &itens[i])
	}
}

// ArquivarLocal copia o SQLite inteiro para destino e esvazia as tabelas de conhecimento
// e experiência. Só chamar depois de conferir que tudo está na Gaiola.
func ArquivarLocal(db *sql.DB, destino string) error {
	if _, err := db.Exec(`VACUUM INTO ?`, destino); err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, t := range []string{"experience_example", "experience", "knowledge"} {
		if _, err := tx.Exec(`DELETE FROM ` + t); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Buscar procura na Gaiola e cai para a busca local (SearchIn) se ela não responder.
func (ks *KnowledgeStore) Buscar(ctx context.Context, query, domain string, limit int, soRelevante bool) []Knowledge {
	if ks.rag == nil || strings.TrimSpace(query) == "" {
		return ks.SearchIn(query, domain, limit)
	}
	ids, err := ks.rag.Buscar(ctx, RagConsulta{Texto: query, Categorias: categoriaRag(RagConhecimento, domain), Limite: limit, SoRelevante: soRelevante})
	if err != nil {
		return ks.SearchIn(query, domain, limit)
	}
	out := make([]Knowledge, 0, len(ids))
	for _, ext := range ids {
		if id, ok := idRag(RagConhecimento, ext); ok {
			if k, ok := ks.Get(id); ok && k.Enabled {
				out = append(out, k)
			}
		}
	}
	return out
}

// Buscar procura na Gaiola e cai para a busca local (SearchIn) se ela não responder.
func (es *ExperienceStore) Buscar(ctx context.Context, query, domain string, limit int, soRelevante bool) []Experience {
	if es.rag == nil || strings.TrimSpace(query) == "" {
		return es.SearchIn(query, domain, limit)
	}
	out, err := es.buscarRag(ctx, query, domain, limit, soRelevante)
	if err != nil {
		return es.SearchIn(query, domain, limit)
	}
	return out
}

func (es *ExperienceStore) buscarRag(ctx context.Context, query, domain string, limit int, soRelevante bool) ([]Experience, error) {
	ids, err := es.rag.Buscar(ctx, RagConsulta{Texto: query, Categorias: categoriaRag(RagExperiencia, domain), Limite: limit, SoRelevante: soRelevante})
	if err != nil {
		return nil, err
	}
	out := make([]Experience, 0, len(ids))
	for _, ext := range ids {
		if id, ok := idRag(RagExperiencia, ext); ok {
			if e, ok := es.Get(id); ok && e.Enabled {
				out = append(out, e)
			}
		}
	}
	return out, nil
}

// Parecidas soma aos candidatos por palavras (Candidates) os que a Gaiola acha por
// SIGNIFICADO — a mesma técnica escrita com outras palavras. Os locais vêm primeiro.
func (es *ExperienceStore) Parecidas(ctx context.Context, cand Experience, limit int) []Experience {
	out := es.Candidates(cand, limit)
	if es.rag == nil {
		return out
	}
	sem, err := es.buscarRag(ctx, cand.Title+"\n"+cand.Trigger+"\n"+cand.Technique, "", 3, true)
	if err != nil {
		return out
	}
	seen := map[string]bool{}
	for _, e := range out {
		seen[e.ID] = true
	}
	for _, e := range sem {
		if !seen[e.ID] {
			out = append(out, e)
		}
	}
	return out
}

// ItemMissao é um fato ou achado recuperado da memória da missão.
type ItemMissao struct {
	Tipo    string // RagFato | RagAchado
	ID      int64
	Target  string
	Resumo  string
	Detalhe string
	Nivel   string // confiança do fato ou severidade do achado
}

// BuscarMissao procura SÓ nos fatos e achados da tarefa em curso. Sem tarefa, nada.
func (s *Store) BuscarMissao(ctx context.Context, query string, limit int, soRelevante bool) []ItemMissao {
	task := s.CurrentTask()
	query = strings.TrimSpace(query)
	if task == "" || query == "" {
		return nil
	}
	itens := map[string]ItemMissao{}
	var ordem []string
	add := func(it ItemMissao) {
		k := IDMissao(it.Tipo, task, it.ID)
		itens[k] = it
		ordem = append(ordem, k)
	}
	for _, f := range s.FindingsFor(task) {
		add(ItemMissao{RagAchado, f.ID, f.Target, f.Title, f.Detail, f.Severity})
	}
	for _, f := range s.FactsFor(task) {
		add(ItemMissao{RagFato, f.ID, f.Target, f.Summary, f.Detail, f.Confidence})
	}
	if s.rag != nil {
		ids, err := s.rag.Buscar(ctx, RagConsulta{Texto: query, Missao: task, Limite: limit, SoRelevante: soRelevante})
		if err == nil {
			out := make([]ItemMissao, 0, len(ids))
			for _, id := range ids {
				if it, ok := itens[id]; ok { // segunda trava: só itens desta tarefa
					out = append(out, it)
				}
			}
			return out
		}
	}
	// Reserva local: conta os termos (3+ letras) presentes.
	type hit struct {
		it ItemMissao
		n  int
	}
	var hits []hit
	termos := expTokens(query)
	for _, k := range ordem {
		it := itens[k]
		hay := strings.ToLower(it.Target + " " + it.Resumo + " " + it.Detalhe)
		n := 0
		for t := range termos {
			if strings.Contains(hay, t) {
				n++
			}
		}
		if n > 0 && (!soRelevante || n*2 >= len(termos)) {
			hits = append(hits, hit{it, n})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].n > hits[j].n })
	if limit > 0 && len(hits) > limit {
		hits = hits[:limit]
	}
	out := make([]ItemMissao, 0, len(hits))
	for _, h := range hits {
		out = append(out, h.it)
	}
	return out
}

// IDMissao é o id externo de um item de missão: "fato:<task>:<n>".
func IDMissao(tipo, task string, id int64) string {
	return tipo + ":" + task + ":" + strconv.FormatInt(id, 10)
}
