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
	KnowledgeManual = "manual"
	KnowledgeCVE    = "cve"
	KnowledgeImport = "import"
	// KnowledgeLearned marca o que um worker comprovou numa missão e gravou (action=add).
	KnowledgeLearned = "learned"
)

type Knowledge struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	Category  string   `json:"category,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	Trigger   string   `json:"trigger,omitempty"`
	Technique string   `json:"technique"`
	Source    string   `json:"source,omitempty"`
	SourceURL string   `json:"source_url,omitempty"`
	Severity  string   `json:"severity,omitempty"`
	Enabled   bool     `json:"enabled"`
	Created   string   `json:"created"`
	Updated   string   `json:"updated,omitempty"`
	// OriginTask / OriginFinding: proveniência do card aprendido — a missão e o achado
	// de que ele nasceu (0/"" quando a origem não foi registrada: manual, import, ou
	// aprendido antes desta coluna). Round-trip pela Gaiola junto do resto do registro.
	OriginTask    string `json:"origin_task,omitempty"`
	OriginFinding int64  `json:"origin_finding,omitempty"`
	// Domain é a classificação DERIVADA (não persistida): preenchida ao ler.
	Domain string `json:"domain,omitempty"`
}

func (k Knowledge) withDomain() Knowledge {
	k.Domain = Classify(k.Category, k.Tags, k.Title)
	return k
}

type KnowledgeStore struct {
	mu    sync.Mutex
	db    *sql.DB
	items []*Knowledge
	rag   Rag
	// listCache guarda a lista ORDENADA e com o domínio já classificado, construída sob
	// demanda e invalidada (→nil) a cada escrita de conhecimento. A reconciliação com a
	// Gaiola chama List() a cada mudança de MISSÃO (que não toca o conhecimento), então
	// sem o cache os ~1500 cards seriam reordenados e reclassificados (Classify por item)
	// a toa, sob ks.mu, segurando o SearchIn dos workers.
	listCache []Knowledge
}

const knowledgeCols = `id, title, category, tags, trigger_text, technique, source, source_url, severity, enabled, created, updated, origin_task, origin_finding`

func OpenKnowledge(db *sql.DB, legacyJSONL string) (*KnowledgeStore, error) {
	ks := &KnowledgeStore{db: db}
	if err := migrateLegacyJSONL(db, legacyJSONL, func(tx *sql.Tx, line []byte) error {
		var k Knowledge
		if json.Unmarshal(line, &k) != nil || k.ID == "" {
			return nil
		}
		dup, err := knowledgeTitleTaken(tx, k.ID, k.Title)
		if err != nil || dup {
			return err
		}
		return writeKnowledge(tx, &k)
	}); err != nil {
		return nil, err
	}
	rows, err := db.Query(`SELECT ` + knowledgeCols + ` FROM knowledge ORDER BY rowid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k Knowledge
		var tags string
		var enabled int
		if err := rows.Scan(&k.ID, &k.Title, &k.Category, &tags, &k.Trigger, &k.Technique, &k.Source, &k.SourceURL, &k.Severity, &enabled, &k.Created, &k.Updated, &k.OriginTask, &k.OriginFinding); err != nil {
			return nil, err
		}
		k.Tags = tagsFromJSON(tags)
		k.Enabled = enabled != 0
		cp := k
		ks.items = append(ks.items, &cp)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return ks, nil
}

type execer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

func knowledgeTitleTaken(tx *sql.Tx, id, title string) (bool, error) {
	rows, err := tx.Query(`SELECT id, title FROM knowledge`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	key := normTitle(title)
	for rows.Next() {
		var otherID, otherTitle string
		if err := rows.Scan(&otherID, &otherTitle); err != nil {
			return false, err
		}
		if otherID != id && normTitle(otherTitle) == key {
			return true, nil
		}
	}
	return false, rows.Err()
}

func writeKnowledge(x execer, k *Knowledge) error {
	_, err := x.Exec(`INSERT INTO knowledge (`+knowledgeCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET title=excluded.title, category=excluded.category, tags=excluded.tags,
		trigger_text=excluded.trigger_text, technique=excluded.technique, source=excluded.source,
		source_url=excluded.source_url, severity=excluded.severity, enabled=excluded.enabled,
		created=excluded.created, updated=excluded.updated,
		origin_task=excluded.origin_task, origin_finding=excluded.origin_finding`,
		k.ID, k.Title, k.Category, tagsToJSON(k.Tags), k.Trigger, k.Technique, k.Source, k.SourceURL, k.Severity,
		boolInt(k.Enabled), k.Created, k.Updated, k.OriginTask, k.OriginFinding)
	return err
}

func (ks *KnowledgeStore) persist(k *Knowledge) {
	ks.listCache = nil // conteúdo mudou: invalida o cache de List()
	if ks.rag != nil {
		ks.rag.Anotar(RagConhecimento+":"+k.ID, k)
		return
	}
	logDBErr("gravar conhecimento "+k.ID, writeKnowledge(ks.db, k))
}

func (ks *KnowledgeStore) remove(ids ...string) {
	ks.listCache = nil // conteúdo mudou: invalida o cache de List()
	if ks.rag != nil {
		for _, id := range ids {
			ks.rag.Anotar(RagConhecimento+":"+id, nil)
		}
		return
	}
	tx, err := ks.db.Begin()
	if err != nil {
		logDBErr("apagar conhecimento", err)
		return
	}
	for _, id := range ids {
		if _, err := tx.Exec(`DELETE FROM knowledge WHERE id = ?`, id); err != nil {
			tx.Rollback()
			logDBErr("apagar conhecimento "+id, err)
			return
		}
	}
	logDBErr("apagar conhecimento", tx.Commit())
}

func (ks *KnowledgeStore) sorted() []*Knowledge {
	out := make([]*Knowledge, len(ks.items))
	copy(out, ks.items)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].Title < out[j].Title
	})
	return out
}

func (ks *KnowledgeStore) List() []Knowledge {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if ks.listCache == nil {
		src := ks.sorted()
		cache := make([]Knowledge, 0, len(src))
		for _, k := range src {
			cache = append(cache, k.withDomain())
		}
		ks.listCache = cache
	}
	out := make([]Knowledge, len(ks.listCache))
	copy(out, ks.listCache)
	return out
}

func (ks *KnowledgeStore) Get(id string) (Knowledge, bool) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for _, k := range ks.items {
		if k.ID == id {
			return k.withDomain(), true
		}
	}
	return Knowledge{}, false
}

func (ks *KnowledgeStore) Count() int {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return len(ks.items)
}

func (ks *KnowledgeStore) CountEnabled() int {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	n := 0
	for _, k := range ks.items {
		if k.Enabled {
			n++
		}
	}
	return n
}

func normSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "crit":
		return "critical"
	case "high":
		return "high"
	case "medium", "med":
		return "medium"
	case "low":
		return "low"
	default:
		return "info"
	}
}

func normTitle(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	lastSpace := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastSpace = false
		} else if !lastSpace {
			b.WriteByte(' ')
			lastSpace = true
		}
	}
	return strings.TrimSpace(b.String())
}

func (ks *KnowledgeStore) Add(k Knowledge) Knowledge {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	k.ID = genShortID()
	k.Created = time.Now().Format(time.RFC3339)
	k.Updated = k.Created
	k.Title = strings.TrimSpace(k.Title)
	if k.Title == "" {
		k.Title = "padrao-" + k.ID[:6]
	}
	k.Category = strings.ToLower(strings.TrimSpace(k.Category))
	k.Severity = normSeverity(k.Severity)
	if strings.TrimSpace(k.Source) == "" {
		k.Source = KnowledgeManual
	}
	cp := k
	ks.items = append(ks.items, &cp)
	ks.persist(&cp)
	return cp
}

func (ks *KnowledgeStore) AddOrUpdateByTitle(k Knowledge) (Knowledge, bool) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	key := normTitle(k.Title)
	for _, q := range ks.items {
		if normTitle(q.Title) == key {
			if strings.TrimSpace(k.Category) != "" {
				q.Category = strings.ToLower(strings.TrimSpace(k.Category))
			}
			if len(k.Tags) > 0 {
				q.Tags = mergeTags(q.Tags, k.Tags)
			}
			if strings.TrimSpace(k.Trigger) != "" {
				q.Trigger = k.Trigger
			}
			if strings.TrimSpace(k.Technique) != "" {
				q.Technique = k.Technique
			}
			if strings.TrimSpace(k.Severity) != "" {
				q.Severity = normSeverity(k.Severity)
			}
			if strings.TrimSpace(k.SourceURL) != "" {
				q.SourceURL = k.SourceURL
			}
			if strings.TrimSpace(k.Source) != "" {
				q.Source = k.Source
			}
			q.Updated = time.Now().Format(time.RFC3339)
			ks.persist(q)
			return *q, false
		}
	}
	k.ID = genShortID()
	k.Created = time.Now().Format(time.RFC3339)
	k.Updated = k.Created
	k.Title = strings.TrimSpace(k.Title)
	k.Category = strings.ToLower(strings.TrimSpace(k.Category))
	k.Severity = normSeverity(k.Severity)
	if strings.TrimSpace(k.Source) == "" {
		k.Source = KnowledgeManual
	}
	cp := k
	ks.items = append(ks.items, &cp)
	ks.persist(&cp)
	return cp, true
}

// O rótulo é neutro de propósito: entre os casos há hipóteses que foram REFUTADAS.
const tituloCasos = "Casos já testados (hipótese — o que se aprendeu):"

// maxCasosPorTecnica limita quantos casos a seção "Casos já testados" guarda. Sem teto,
// um card "quente" inchava a cada missão: o action=get devolvia a técnica inteira e o doc
// gigante embutia mal na Gaiola, degradando a busca semântica. Mantém-se os mais recentes.
const maxCasosPorTecnica = 12

// casoSimilar é o limiar de Jaccard acima do qual dois casos são tratados como o mesmo.
const casoSimilar = 0.8

// AppendCase anexa à técnica um caso testado (outro payload, outro caminho). Deduplica por
// semelhança (substring OU Jaccard de tokens, não só substring exata), limita a quantidade
// de casos e preserva a 1ª linha da técnica (a única que o worker recebe no hint automático).
// Repetido ou vazio, não muda nada; false = id inexistente.
func (ks *KnowledgeStore) AppendCase(id, caso string) (Knowledge, bool) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for _, q := range ks.items {
		if q.ID != id {
			continue
		}
		v := strings.Join(strings.Fields(caso), " ")
		key := normTitle(v)
		if key == "" {
			return *q, true
		}
		head, casos := splitCasos(q.Technique)
		// Já contido na própria técnica (fora da seção de casos)? nada a fazer.
		if strings.Contains(normTitle(head), key) {
			return *q, true
		}
		vtok := tokens(v)
		for _, c := range casos {
			ck := normTitle(c)
			if ck == key || strings.Contains(ck, key) || jaccard(vtok, tokens(c)) >= casoSimilar {
				return *q, true
			}
		}
		casos = append(casos, v)
		if len(casos) > maxCasosPorTecnica {
			casos = casos[len(casos)-maxCasosPorTecnica:]
		}
		q.Technique = rebuildCasos(head, casos)
		q.Updated = time.Now().Format(time.RFC3339)
		ks.persist(q)
		return *q, true
	}
	return Knowledge{}, false
}

// splitCasos separa a técnica em (cabeçalho, casos). O cabeçalho é tudo antes do rótulo
// tituloCasos (ou a técnica inteira, se ele não existir); casos são as linhas "- ..." dele.
func splitCasos(tech string) (head string, casos []string) {
	i := strings.Index(tech, tituloCasos)
	if i < 0 {
		return strings.TrimRight(tech, "\n"), nil
	}
	head = strings.TrimRight(tech[:i], "\n")
	for _, ln := range strings.Split(tech[i+len(tituloCasos):], "\n") {
		ln = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ln), "- "))
		if ln != "" {
			casos = append(casos, ln)
		}
	}
	return head, casos
}

// rebuildCasos remonta a técnica a partir do cabeçalho e dos casos (um por linha "- ").
func rebuildCasos(head string, casos []string) string {
	head = strings.TrimRight(head, "\n")
	if len(casos) == 0 {
		return head
	}
	var b strings.Builder
	b.WriteString(head)
	b.WriteString("\n\n" + tituloCasos)
	for _, c := range casos {
		b.WriteString("\n- " + c)
	}
	return b.String()
}

func mergeTags(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range append(a, b...) {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out
}

func (ks *KnowledgeStore) Update(id string, k Knowledge) (Knowledge, bool) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for _, q := range ks.items {
		if q.ID == id {
			if strings.TrimSpace(k.Title) != "" {
				q.Title = strings.TrimSpace(k.Title)
			}
			q.Category = strings.ToLower(strings.TrimSpace(k.Category))
			q.Tags = k.Tags
			q.Trigger = k.Trigger
			q.Technique = k.Technique
			q.Severity = normSeverity(k.Severity)
			q.SourceURL = k.SourceURL
			if strings.TrimSpace(k.Source) != "" {
				q.Source = k.Source
			}
			q.Updated = time.Now().Format(time.RFC3339)
			ks.persist(q)
			return *q, true
		}
	}
	return Knowledge{}, false
}

func (ks *KnowledgeStore) SetEnabled(id string, enabled bool) bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for _, q := range ks.items {
		if q.ID == id {
			q.Enabled = enabled
			q.Updated = time.Now().Format(time.RFC3339)
			ks.persist(q)
			return true
		}
	}
	return false
}

func (ks *KnowledgeStore) Delete(id string) bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	for i, q := range ks.items {
		if q.ID == id {
			ks.items = append(ks.items[:i], ks.items[i+1:]...)
			ks.remove(id)
			return true
		}
	}
	return false
}

func (ks *KnowledgeStore) DeleteBySource(source string) int {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	source = strings.ToLower(strings.TrimSpace(source))
	kept := ks.items[:0]
	var gone []string
	for _, q := range ks.items {
		if strings.ToLower(q.Source) == source {
			gone = append(gone, q.ID)
			continue
		}
		kept = append(kept, q)
	}
	ks.items = kept
	if len(gone) > 0 {
		ks.remove(gone...)
	}
	return len(gone)
}

func (ks *KnowledgeStore) Search(query string, limit int) []Knowledge {
	return ks.SearchIn(query, "", limit)
}

// SearchIn é como Search mas, se domain != "", só devolve itens cujo domínio derivado
// bata com o slug pedido.
func (ks *KnowledgeStore) SearchIn(query, domain string, limit int) []Knowledge {
	q := strings.ToLower(strings.TrimSpace(query))
	domain = strings.ToLower(strings.TrimSpace(domain))
	ks.mu.Lock()
	defer ks.mu.Unlock()
	type scored struct {
		k     *Knowledge
		score int
	}
	var hits []scored
	terms := strings.Fields(q)
	for _, k := range ks.items {
		if !k.Enabled {
			continue
		}
		if domain != "" && Classify(k.Category, k.Tags, k.Title) != domain {
			continue
		}
		hay := strings.ToLower(k.Title + " " + k.Category + " " + strings.Join(k.Tags, " ") + " " + k.Trigger + " " + k.Technique)
		score := 0
		if q != "" {
			for _, t := range terms {
				if strings.Contains(hay, t) {
					score++
				}
				if strings.Contains(strings.ToLower(k.Title), t) {
					score += 2
				}
			}
			if score == 0 {
				continue
			}
		}
		cp := k
		hits = append(hits, scored{cp, score})
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].score > hits[j].score })
	if limit <= 0 || limit > len(hits) {
		limit = len(hits)
	}
	out := make([]Knowledge, 0, limit)
	for i := 0; i < limit; i++ {
		out = append(out, hits[i].k.withDomain())
	}
	return out
}

// ClassMap devolve o mapa compacto da base por domínio, para o prompt do planner.
func (ks *KnowledgeStore) ClassMap() string {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	rows := make([]classRow, 0, len(ks.items))
	for _, k := range ks.items {
		rows = append(rows, classRow{k.Category, k.Tags, k.Title, k.Enabled})
	}
	return buildClassMap("== MAPA DA BASE DE CONHECIMENTO DE ATAQUE por domínio", "knowledge", rows)
}

func (ks *KnowledgeStore) Index(limit int) string {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	var picked []*Knowledge
	for _, k := range ks.sorted() {
		if k.Enabled {
			picked = append(picked, k)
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
	b.WriteString("== BASE DE CONHECIMENTO DE ATAQUE (padrões conhecidos — use-os para levantar hipóteses, cruzando com os fatos do alvo) ==\n")
	cat := ""
	for _, k := range picked {
		if k.Category != cat {
			cat = k.Category
			label := cat
			if label == "" {
				label = "geral"
			}
			b.WriteString("\n[" + label + "]\n")
		}
		b.WriteString("- " + k.Title)
		if strings.TrimSpace(k.Trigger) != "" {
			b.WriteString(" — quando: " + strings.TrimSpace(k.Trigger))
		}
		b.WriteString("\n")
	}
	if capped {
		b.WriteString("\n(" + strconv.Itoa(total) + " padrões no total; " + strconv.Itoa(limit) + " listados. O worker pode buscar o detalhe de qualquer padrão com a ferramenta \"knowledge\".)\n")
	} else {
		b.WriteString("\n(Detalhe de exploração de cada padrão: ferramenta \"knowledge\" (action=get/search).)\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func (ks *KnowledgeStore) Guidance(role string) string {
	switch normScope(role) {
	case SkillPlanner, SkillBoth:
		return ks.ClassMap()
	default:
		return ""
	}
}

// Candidates devolve os itens mais parecidos com cand por palavras (categoria, título,
// gatilho e tags), para a curadoria deduplicar.
func (ks *KnowledgeStore) Candidates(cand Knowledge, limit int) []Knowledge {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	cat := strings.ToLower(strings.TrimSpace(cand.Category))
	candTok := tokens(cand.Title + " " + cand.Trigger + " " + strings.Join(cand.Tags, " "))
	type scored struct {
		k     *Knowledge
		score float64
	}
	var hits []scored
	for _, k := range ks.items {
		score := jaccard(candTok, tokens(k.Title+" "+k.Trigger+" "+strings.Join(k.Tags, " "))) * 2
		if cat != "" && strings.ToLower(k.Category) == cat {
			score++
		}
		if score > 0 {
			hits = append(hits, scored{k, score})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].score > hits[j].score })
	if limit > 0 && len(hits) > limit {
		hits = hits[:limit]
	}
	out := make([]Knowledge, 0, len(hits))
	for _, h := range hits {
		out = append(out, *h.k)
	}
	return out
}

func tokens(s string) map[string]bool {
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
