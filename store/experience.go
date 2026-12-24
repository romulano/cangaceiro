package store

import (
	"database/sql"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ExperienceLearned = "learned"
	ExperienceManual  = "manual"
)

type ExperienceExample struct {
	Hypothesis string `json:"hypothesis"`
	Why        string `json:"why,omitempty"`
	Evidence   string `json:"evidence,omitempty"`
	Created    string `json:"created"`
}

type Experience struct {
	ID        string              `json:"id"`
	Title     string              `json:"title"`
	Category  string              `json:"category,omitempty"`
	Tags      []string            `json:"tags,omitempty"`
	Trigger   string              `json:"trigger,omitempty"`
	Technique string              `json:"technique"`
	Why       string              `json:"why,omitempty"`
	Examples  []ExperienceExample `json:"examples,omitempty"`
	Source    string              `json:"source,omitempty"`
	Severity  string              `json:"severity,omitempty"`
	TimesSeen int                 `json:"times_seen"`
	Enabled   bool                `json:"enabled"`
	Created   string              `json:"created"`
	Updated   string              `json:"updated,omitempty"`
	// Domain é a classificação DERIVADA (não persistida): preenchida ao ler.
	Domain string `json:"domain,omitempty"`
}

func (e Experience) withDomain() Experience {
	e.Domain = Classify(e.Category, e.Tags, e.Title)
	return e
}

type ExperienceStore struct {
	mu    sync.Mutex
	db    *sql.DB
	items []*Experience
	rag   Rag
}

const experienceCols = `id, title, category, tags, trigger_text, technique, why, source, severity, times_seen, enabled, created, updated`

func OpenExperience(db *sql.DB, legacyJSONL string) (*ExperienceStore, error) {
	es := &ExperienceStore{db: db}
	if err := migrateLegacyJSONL(db, legacyJSONL, func(tx *sql.Tx, line []byte) error {
		var e Experience
		if json.Unmarshal(line, &e) != nil || e.ID == "" {
			return nil
		}
		return writeExperience(tx, &e)
	}); err != nil {
		return nil, err
	}
	if err := es.load(); err != nil {
		return nil, err
	}
	return es, nil
}

func (es *ExperienceStore) load() error {
	rows, err := es.db.Query(`SELECT ` + experienceCols + ` FROM experience ORDER BY rowid`)
	if err != nil {
		return err
	}
	byID := map[string]*Experience{}
	for rows.Next() {
		var e Experience
		var tags string
		var enabled int
		if err := rows.Scan(&e.ID, &e.Title, &e.Category, &tags, &e.Trigger, &e.Technique, &e.Why, &e.Source, &e.Severity, &e.TimesSeen, &enabled, &e.Created, &e.Updated); err != nil {
			rows.Close()
			return err
		}
		e.Tags = tagsFromJSON(tags)
		e.Enabled = enabled != 0
		cp := e
		es.items = append(es.items, &cp)
		byID[cp.ID] = &cp
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	ex, err := es.db.Query(`SELECT experience_id, hypothesis, why, evidence, created FROM experience_example ORDER BY experience_id, pos`)
	if err != nil {
		return err
	}
	defer ex.Close()
	for ex.Next() {
		var id string
		var x ExperienceExample
		if err := ex.Scan(&id, &x.Hypothesis, &x.Why, &x.Evidence, &x.Created); err != nil {
			return err
		}
		if e := byID[id]; e != nil {
			e.Examples = append(e.Examples, x)
		}
	}
	return ex.Err()
}

func writeExperience(tx *sql.Tx, e *Experience) error {
	if _, err := tx.Exec(`INSERT INTO experience (`+experienceCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET title=excluded.title, category=excluded.category, tags=excluded.tags,
		trigger_text=excluded.trigger_text, technique=excluded.technique, why=excluded.why, source=excluded.source,
		severity=excluded.severity, times_seen=excluded.times_seen, enabled=excluded.enabled,
		created=excluded.created, updated=excluded.updated`,
		e.ID, e.Title, e.Category, tagsToJSON(e.Tags), e.Trigger, e.Technique, e.Why, e.Source, e.Severity,
		e.TimesSeen, boolInt(e.Enabled), e.Created, e.Updated); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM experience_example WHERE experience_id = ?`, e.ID); err != nil {
		return err
	}
	for i, x := range e.Examples {
		if _, err := tx.Exec(`INSERT INTO experience_example (experience_id, pos, hypothesis, why, evidence, created) VALUES (?,?,?,?,?,?)`,
			e.ID, i, x.Hypothesis, x.Why, x.Evidence, x.Created); err != nil {
			return err
		}
	}
	return nil
}

func (es *ExperienceStore) persist(e *Experience) {
	if es.rag != nil {
		es.rag.Anotar(RagExperiencia+":"+e.ID, e)
		return
	}
	tx, err := es.db.Begin()
	if err != nil {
		logDBErr("gravar experiência "+e.ID, err)
		return
	}
	if err := writeExperience(tx, e); err != nil {
		tx.Rollback()
		logDBErr("gravar experiência "+e.ID, err)
		return
	}
	logDBErr("gravar experiência "+e.ID, tx.Commit())
}

func (es *ExperienceStore) remove(ids ...string) {
	if es.rag != nil {
		for _, id := range ids {
			es.rag.Anotar(RagExperiencia+":"+id, nil)
		}
		return
	}
	tx, err := es.db.Begin()
	if err != nil {
		logDBErr("apagar experiência", err)
		return
	}
	for _, id := range ids {
		if _, err := tx.Exec(`DELETE FROM experience WHERE id = ?`, id); err != nil {
			tx.Rollback()
			logDBErr("apagar experiência "+id, err)
			return
		}
	}
	logDBErr("apagar experiência", tx.Commit())
}

func (es *ExperienceStore) sorted() []*Experience {
	out := make([]*Experience, len(es.items))
	copy(out, es.items)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].Title < out[j].Title
	})
	return out
}

func (es *ExperienceStore) List() []Experience {
	es.mu.Lock()
	defer es.mu.Unlock()
	src := es.sorted()
	out := make([]Experience, 0, len(src))
	for _, e := range src {
		out = append(out, e.withDomain())
	}
	return out
}

func (es *ExperienceStore) Get(id string) (Experience, bool) {
	es.mu.Lock()
	defer es.mu.Unlock()
	for _, e := range es.items {
		if e.ID == id {
			return e.withDomain(), true
		}
	}
	return Experience{}, false
}

func (es *ExperienceStore) Count() int {
	es.mu.Lock()
	defer es.mu.Unlock()
	return len(es.items)
}

func (es *ExperienceStore) CountEnabled() int {
	es.mu.Lock()
	defer es.mu.Unlock()
	n := 0
	for _, e := range es.items {
		if e.Enabled {
			n++
		}
	}
	return n
}

func normExample(ex ExperienceExample) ExperienceExample {
	ex.Hypothesis = strings.TrimSpace(ex.Hypothesis)
	ex.Why = strings.TrimSpace(ex.Why)
	ex.Evidence = strings.TrimSpace(ex.Evidence)
	if ex.Created == "" {
		ex.Created = time.Now().Format(time.RFC3339)
	}
	return ex
}

func (es *ExperienceStore) Add(e Experience) Experience {
	es.mu.Lock()
	defer es.mu.Unlock()
	e.ID = genShortID()
	e.Created = time.Now().Format(time.RFC3339)
	e.Updated = e.Created
	e.Title = strings.TrimSpace(e.Title)
	if e.Title == "" {
		e.Title = "experiencia-" + e.ID[:6]
	}
	e.Category = strings.ToLower(strings.TrimSpace(e.Category))
	e.Severity = normSeverity(e.Severity)
	if strings.TrimSpace(e.Source) == "" {
		e.Source = ExperienceLearned
	}
	cleaned := e.Examples[:0]
	for _, ex := range e.Examples {
		ex = normExample(ex)
		if ex.Hypothesis != "" {
			cleaned = append(cleaned, ex)
		}
	}
	e.Examples = cleaned
	if e.TimesSeen < 1 {
		e.TimesSeen = 1
	}
	cp := e
	es.items = append(es.items, &cp)
	es.persist(&cp)
	return cp
}

func (es *ExperienceStore) AppendExample(id string, ex ExperienceExample) (Experience, bool) {
	es.mu.Lock()
	defer es.mu.Unlock()
	for _, q := range es.items {
		if q.ID != id {
			continue
		}
		ex = normExample(ex)
		if ex.Hypothesis != "" {
			dup := false
			for _, old := range q.Examples {
				if normTitle(old.Hypothesis) == normTitle(ex.Hypothesis) {
					dup = true
					break
				}
			}
			if !dup {
				q.Examples = append(q.Examples, ex)
			}
		}
		q.TimesSeen++
		q.Updated = time.Now().Format(time.RFC3339)
		es.persist(q)
		return *q, true
	}
	return Experience{}, false
}

func (es *ExperienceStore) Reinforce(id string) (Experience, bool) {
	es.mu.Lock()
	defer es.mu.Unlock()
	for _, q := range es.items {
		if q.ID == id {
			q.TimesSeen++
			q.Updated = time.Now().Format(time.RFC3339)
			es.persist(q)
			return *q, true
		}
	}
	return Experience{}, false
}

func (es *ExperienceStore) Update(id string, e Experience) (Experience, bool) {
	es.mu.Lock()
	defer es.mu.Unlock()
	for _, q := range es.items {
		if q.ID == id {
			if strings.TrimSpace(e.Title) != "" {
				q.Title = strings.TrimSpace(e.Title)
			}
			q.Category = strings.ToLower(strings.TrimSpace(e.Category))
			q.Tags = e.Tags
			q.Trigger = e.Trigger
			q.Technique = e.Technique
			q.Why = e.Why
			q.Severity = normSeverity(e.Severity)
			if strings.TrimSpace(e.Source) != "" {
				q.Source = e.Source
			}
			q.Updated = time.Now().Format(time.RFC3339)
			es.persist(q)
			return *q, true
		}
	}
	return Experience{}, false
}

func (es *ExperienceStore) SetEnabled(id string, enabled bool) bool {
	es.mu.Lock()
	defer es.mu.Unlock()
	for _, q := range es.items {
		if q.ID == id {
			q.Enabled = enabled
			q.Updated = time.Now().Format(time.RFC3339)
			es.persist(q)
			return true
		}
	}
	return false
}

func (es *ExperienceStore) Delete(id string) bool {
	es.mu.Lock()
	defer es.mu.Unlock()
	for i, q := range es.items {
		if q.ID == id {
			es.items = append(es.items[:i], es.items[i+1:]...)
			es.remove(id)
			return true
		}
	}
	return false
}

func (es *ExperienceStore) DeleteBySource(source string) int {
	es.mu.Lock()
	defer es.mu.Unlock()
	source = strings.ToLower(strings.TrimSpace(source))
	kept := es.items[:0]
	var gone []string
	for _, q := range es.items {
		if strings.ToLower(firstNonEmptyStr(q.Source, ExperienceLearned)) == source {
			gone = append(gone, q.ID)
			continue
		}
		kept = append(kept, q)
	}
	es.items = kept
	if len(gone) > 0 {
		es.remove(gone...)
	}
	return len(gone)
}

func firstNonEmptyStr(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func expHay(e *Experience) string {
	var b strings.Builder
	b.WriteString(e.Title + " " + e.Category + " " + strings.Join(e.Tags, " ") + " " + e.Trigger + " " + e.Technique + " " + e.Why)
	for _, ex := range e.Examples {
		b.WriteString(" " + ex.Hypothesis + " " + ex.Why)
	}
	return strings.ToLower(b.String())
}

func (es *ExperienceStore) Search(query string, limit int) []Experience {
	return es.SearchIn(query, "", limit)
}

// SearchIn é como Search mas, se domain != "", só devolve itens cujo domínio derivado
// bata com o slug pedido.
func (es *ExperienceStore) SearchIn(query, domain string, limit int) []Experience {
	q := strings.ToLower(strings.TrimSpace(query))
	domain = strings.ToLower(strings.TrimSpace(domain))
	es.mu.Lock()
	defer es.mu.Unlock()
	type scored struct {
		e     *Experience
		score int
	}
	var hits []scored
	terms := strings.Fields(q)
	for _, e := range es.items {
		if !e.Enabled {
			continue
		}
		if domain != "" && Classify(e.Category, e.Tags, e.Title) != domain {
			continue
		}
		hay := expHay(e)
		score := 0
		if q != "" {
			for _, t := range terms {
				if strings.Contains(hay, t) {
					score++
				}
				if strings.Contains(strings.ToLower(e.Title), t) {
					score += 2
				}
			}
			if score == 0 {
				continue
			}
		}
		score += e.TimesSeen
		cp := e
		hits = append(hits, scored{cp, score})
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].score > hits[j].score })
	if limit <= 0 || limit > len(hits) {
		limit = len(hits)
	}
	out := make([]Experience, 0, limit)
	for i := 0; i < limit; i++ {
		out = append(out, hits[i].e.withDomain())
	}
	return out
}

// ClassMap devolve o mapa compacto da base por domínio, para o prompt do planner.
func (es *ExperienceStore) ClassMap() string {
	es.mu.Lock()
	defer es.mu.Unlock()
	rows := make([]classRow, 0, len(es.items))
	for _, e := range es.items {
		rows = append(rows, classRow{e.Category, e.Tags, e.Title, e.Enabled})
	}
	return buildClassMap("== MAPA DA EXPERIÊNCIA (técnicas que JÁ funcionaram) por domínio", "experience", rows)
}

func (es *ExperienceStore) Candidates(cand Experience, limit int) []Experience {
	es.mu.Lock()
	defer es.mu.Unlock()
	cat := strings.ToLower(strings.TrimSpace(cand.Category))
	candTok := expTokens(cand.Title + " " + cand.Trigger + " " + strings.Join(cand.Tags, " "))
	type scored struct {
		e     *Experience
		score float64
	}
	var hits []scored
	for _, e := range es.items {
		score := 0.0
		if cat != "" && strings.ToLower(e.Category) == cat {
			score += 1.0
		}
		tok := expTokens(e.Title + " " + e.Trigger + " " + strings.Join(e.Tags, " "))
		score += jaccard(candTok, tok) * 2.0
		if score <= 0 {
			continue
		}
		cp := e
		hits = append(hits, scored{cp, score})
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].score > hits[j].score })
	if limit <= 0 || limit > len(hits) {
		limit = len(hits)
	}
	out := make([]Experience, 0, limit)
	for i := 0; i < limit; i++ {
		out = append(out, *hits[i].e)
	}
	return out
}

func expTokens(s string) map[string]bool {
	s = strings.ToLower(s)
	set := map[string]bool{}
	var b strings.Builder
	flush := func() {
		if b.Len() >= 3 {
			set[b.String()] = true
		}
		b.Reset()
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return set
}

func jaccard(a, b map[string]bool) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	inter := 0
	for w := range a {
		if b[w] {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

func (es *ExperienceStore) Index(limit int) string {
	es.mu.Lock()
	defer es.mu.Unlock()
	var picked []*Experience
	for _, e := range es.sorted() {
		if e.Enabled {
			picked = append(picked, e)
		}
	}
	if len(picked) == 0 {
		return ""
	}
	total := len(picked)
	capped := false
	if limit > 0 && len(picked) > limit {
		picked = picked[:limit]
		capped = true
	}
	var b strings.Builder
	b.WriteString("== EXPERIÊNCIA (técnicas de ATAQUE que JÁ funcionaram em missões anteriores — PESO ALTO ao priorizar hipóteses, mas NÃO é prova: cada rota ainda exige o seu teste decisivo) ==\n")
	cat := ""
	for _, e := range picked {
		if e.Category != cat {
			cat = e.Category
			label := cat
			if label == "" {
				label = "geral"
			}
			b.WriteString("\n[" + label + "]\n")
		}
		b.WriteString("- " + e.Title)
		if strings.TrimSpace(e.Trigger) != "" {
			b.WriteString(" — quando: " + strings.TrimSpace(e.Trigger))
		}
		if e.TimesSeen > 1 {
			b.WriteString(" (funcionou " + strconv.Itoa(e.TimesSeen) + "×)")
		}
		b.WriteString("\n")
	}
	if capped {
		b.WriteString("\n(" + strconv.Itoa(total) + " experiências no total; " + strconv.Itoa(limit) + " listadas. Detalhe/variações: ferramenta \"experience\" (action=get/search).)\n")
	} else {
		b.WriteString("\n(Detalhe/variações de cada experiência: ferramenta \"experience\" (action=get/search).)\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func (es *ExperienceStore) Guidance(role string) string {
	switch normScope(role) {
	case SkillPlanner, SkillBoth:
		return es.ClassMap()
	default:
		return ""
	}
}
