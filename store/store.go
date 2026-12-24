package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
)

type Traffic struct {
	ID          int64             `json:"id"`
	Time        string            `json:"time"`
	TaskID      string            `json:"task,omitempty"`
	Method      string            `json:"method"`
	URL         string            `json:"url"`
	Host        string            `json:"host"`
	Status      int               `json:"status"`
	ReqHeaders  map[string]string `json:"req_headers,omitempty"`
	ReqBody     string            `json:"req_body,omitempty"`
	RespHeaders map[string]string `json:"resp_headers,omitempty"`
	RespBody    string            `json:"resp_body,omitempty"`
	RespLen     int               `json:"resp_len"`
	Truncated   bool              `json:"truncated,omitempty"`
	OffScope    bool              `json:"off_scope,omitempty"`
}

type Asset struct {
	ID     int64             `json:"id"`
	Time   string            `json:"time"`
	TaskID string            `json:"task,omitempty"`
	Type   string            `json:"type"`
	Value  string            `json:"value"`
	Parent string            `json:"parent"`
	Meta   map[string]string `json:"meta,omitempty"`
}

func assetKey(task, typ, val string) string { return task + "\x00" + typ + "\x00" + val }

type Fact struct {
	ID         int64  `json:"id"`
	Time       string `json:"time"`
	TaskID     string `json:"task,omitempty"`
	Target     string `json:"target,omitempty"`
	Summary    string `json:"summary"`
	Detail     string `json:"detail,omitempty"`
	Confidence string `json:"confidence,omitempty"`
	Hyp        string `json:"hyp,omitempty"` // id da hipótese que gerou este fato (proveniência 4.8)
}

type Finding struct {
	ID       int64  `json:"id"`
	Time     string `json:"time"`
	TaskID   string `json:"task,omitempty"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Target   string `json:"target,omitempty"`
	Detail   string `json:"detail,omitempty"`
	Evidence string `json:"evidence,omitempty"`
	Hyp      string `json:"hyp,omitempty"` // id da hipótese que provou este achado (proveniência 4.8)
}

type Store struct {
	mu sync.Mutex

	cur string
	rag Rag

	traffic  []Traffic
	trafficF *os.File
	nextTID  int64

	findings  []Finding
	findingsF *os.File
	nextFID   int64

	facts      []Fact
	factsF     *os.File
	nextFactID int64

	assets      []*Asset
	assetByKey  map[string]*Asset
	assetsF     *os.File
	nextAssetID int64

	capabilities  []Capability
	capabilitiesF *os.File
	nextCapID     int64

	// Proveniência (4.8): hipóteses despachadas na missão, append-only, última
	// linha por id vence. hypByID aponta para o índice vigente em hypotheses.
	hypotheses  []Hypothesis
	hypByID     map[string]int
	hypothesesF *os.File
}

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	s := &Store{nextTID: 1, nextFID: 1, nextFactID: 1, nextAssetID: 1, nextCapID: 1, assetByKey: map[string]*Asset{}, hypByID: map[string]int{}}

	if err := loadJSONL(filepath.Join(dir, "traffic.jsonl"), func(line []byte) {
		var t Traffic
		if json.Unmarshal(line, &t) == nil {
			s.traffic = append(s.traffic, t)
			if t.ID >= s.nextTID {
				s.nextTID = t.ID + 1
			}
		}
	}); err != nil {
		return nil, err
	}
	if err := loadJSONL(filepath.Join(dir, "findings.jsonl"), func(line []byte) {
		var f Finding
		if json.Unmarshal(line, &f) == nil {
			s.findings = append(s.findings, f)
			if f.ID >= s.nextFID {
				s.nextFID = f.ID + 1
			}
		}
	}); err != nil {
		return nil, err
	}

	if err := loadJSONL(filepath.Join(dir, "facts.jsonl"), func(line []byte) {
		var f Fact
		if json.Unmarshal(line, &f) == nil {
			s.facts = append(s.facts, f)
			if f.ID >= s.nextFactID {
				s.nextFactID = f.ID + 1
			}
		}
	}); err != nil {
		return nil, err
	}

	if err := loadJSONL(filepath.Join(dir, "assets.jsonl"), func(line []byte) {
		var a Asset
		if json.Unmarshal(line, &a) == nil && a.Value != "" {
			k := assetKey(a.TaskID, a.Type, a.Value)
			if ex, ok := s.assetByKey[k]; ok {
				mergeAsset(ex, &a)
			} else {
				cp := a
				s.assets = append(s.assets, &cp)
				s.assetByKey[k] = &cp
			}
			if a.ID >= s.nextAssetID {
				s.nextAssetID = a.ID + 1
			}
		}
	}); err != nil {
		return nil, err
	}

	if err := loadJSONL(filepath.Join(dir, "capabilities.jsonl"), func(line []byte) {
		var c Capability
		if json.Unmarshal(line, &c) == nil && c.Summary != "" {
			s.capabilities = append(s.capabilities, c)
			if c.ID >= s.nextCapID {
				s.nextCapID = c.ID + 1
			}
		}
	}); err != nil {
		return nil, err
	}

	if err := loadJSONL(filepath.Join(dir, "hypotheses.jsonl"), func(line []byte) {
		var h Hypothesis
		if json.Unmarshal(line, &h) == nil && h.ID != "" {
			if idx, ok := s.hypByID[h.ID]; ok {
				s.hypotheses[idx] = h // última linha por id vence
			} else {
				s.hypotheses = append(s.hypotheses, h)
				s.hypByID[h.ID] = len(s.hypotheses) - 1
			}
		}
	}); err != nil {
		return nil, err
	}

	var err error
	if s.capabilitiesF, err = os.OpenFile(filepath.Join(dir, "capabilities.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err != nil {
		return nil, err
	}
	if s.hypothesesF, err = os.OpenFile(filepath.Join(dir, "hypotheses.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err != nil {
		return nil, err
	}
	if s.trafficF, err = os.OpenFile(filepath.Join(dir, "traffic.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err != nil {
		return nil, err
	}
	if s.findingsF, err = os.OpenFile(filepath.Join(dir, "findings.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err != nil {
		return nil, err
	}
	if s.factsF, err = os.OpenFile(filepath.Join(dir, "facts.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err != nil {
		return nil, err
	}
	if s.assetsF, err = os.OpenFile(filepath.Join(dir, "assets.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() {
	if s.capabilitiesF != nil {
		s.capabilitiesF.Close()
	}
	if s.trafficF != nil {
		s.trafficF.Close()
	}
	if s.findingsF != nil {
		s.findingsF.Close()
	}
	if s.factsF != nil {
		s.factsF.Close()
	}
	if s.assetsF != nil {
		s.assetsF.Close()
	}
	if s.hypothesesF != nil {
		s.hypothesesF.Close()
	}
}

func (s *Store) AddAsset(a Asset) (int64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a.TaskID == "" {
		a.TaskID = s.cur
	}
	k := assetKey(a.TaskID, a.Type, a.Value)
	if ex, ok := s.assetByKey[k]; ok {
		mergeAsset(ex, &a)
		appendJSON(s.assetsF, ex)
		return ex.ID, false
	}
	a.ID = s.nextAssetID
	s.nextAssetID++
	if a.Time == "" {
		a.Time = time.Now().Format(time.RFC3339)
	}
	cp := a
	s.assets = append(s.assets, &cp)
	s.assetByKey[k] = &cp
	appendJSON(s.assetsF, cp)
	return a.ID, true
}

func (s *Store) SetCurrentTask(id string) {
	s.mu.Lock()
	s.cur = id
	s.mu.Unlock()
}

func (s *Store) CurrentTask() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur
}

func (s *Store) Assets() []Asset { return s.AssetsFor("") }

func (s *Store) AssetsFor(task string) []Asset {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Asset, 0, len(s.assets))
	for _, a := range s.assets {
		if task != "" && a.TaskID != task {
			continue
		}
		out = append(out, *a)
	}
	return out
}

func mergeAsset(ex, in *Asset) {
	if in.Parent != "" && ex.Parent == "" {
		ex.Parent = in.Parent
	}
	if len(in.Meta) > 0 {
		if ex.Meta == nil {
			ex.Meta = map[string]string{}
		}
		for k, v := range in.Meta {
			ex.Meta[k] = v
		}
	}
}

func (s *Store) SaveFact(f Fact) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	task := f.TaskID
	if task == "" {
		task = s.cur
	}
	for _, ex := range s.facts {
		if ex.TaskID == task && sameTarget(ex.Target, f.Target) && textNearDup(ex.Summary, f.Summary, 0.8) {
			return ex.ID
		}
	}
	f.ID = s.nextFactID
	s.nextFactID++
	f.TaskID = task
	if f.Time == "" {
		f.Time = time.Now().Format(time.RFC3339)
	}
	s.facts = append(s.facts, f)
	appendJSON(s.factsF, f)
	avisarRag(s.rag)
	return f.ID
}

func (s *Store) Facts() []Fact { return s.FactsFor("") }

func (s *Store) FactsFor(task string) []Fact {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Fact, 0, len(s.facts))
	for _, f := range s.facts {
		if task != "" && f.TaskID != task {
			continue
		}
		out = append(out, f)
	}
	return out
}

func (s *Store) SaveTraffic(t Traffic) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	t.ID = s.nextTID
	s.nextTID++
	if t.TaskID == "" {
		t.TaskID = s.cur
	}
	if t.Time == "" {
		t.Time = time.Now().Format(time.RFC3339)
	}
	s.traffic = append(s.traffic, t)
	appendJSON(s.trafficF, t)
	return t.ID
}

// SeverityValues são os únicos níveis de severidade válidos de um achado.
var SeverityValues = []string{"critical", "high", "medium", "low", "info"}

// NormalizeSeverity reduz a severidade a um dos cinco valores válidos. A
// severidade chegava como texto livre do modelo/alvo e a aba Cadeia a desenhava
// sem escapar (4.3); normalizar na GRAVAÇÃO garante que nunca se guarde um rótulo
// com HTML/script. Aliases comuns (pt/en) mapeiam; o que não casa cai em "info".
func NormalizeSeverity(s string) string {
	switch foldLowerASCII(strings.TrimSpace(s)) {
	case "critical", "crit", "critico", "critica":
		return "critical"
	case "high", "alto", "alta", "severe", "grave":
		return "high"
	case "medium", "med", "moderate", "moderado", "medio", "media":
		return "medium"
	case "low", "baixo", "baixa", "minor":
		return "low"
	default:
		return "info"
	}
}

func (s *Store) SaveFinding(f Finding) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	f.Severity = NormalizeSeverity(f.Severity)
	task := f.TaskID
	if task == "" {
		task = s.cur
	}
	for _, ex := range s.findings {
		if ex.TaskID == task && sameTargetLoose(ex.Target, f.Target) && sameFinding(ex.Title, f.Title) {
			return ex.ID
		}
	}
	f.ID = s.nextFID
	s.nextFID++
	f.TaskID = task
	if f.Time == "" {
		f.Time = time.Now().Format(time.RFC3339)
	}
	s.findings = append(s.findings, f)
	appendJSON(s.findingsF, f)
	avisarRag(s.rag)
	return f.ID
}

func sameTarget(a, b string) bool {
	return strings.ToLower(strings.TrimSpace(a)) == strings.ToLower(strings.TrimSpace(b))
}

var reAcronymSpace = regexp.MustCompile(`\b([A-Z]{1,4})(?:[ \t]+([A-Z]{1,4})){1,3}\b`)

func collapseAcronyms(s string) string {
	return reAcronymSpace.ReplaceAllStringFunc(s, func(m string) string {
		return strings.Join(strings.Fields(m), "")
	})
}

func normDup(s string) string {
	s = collapseAcronyms(s)
	var b strings.Builder
	space := false
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			space = false
		} else if !space {
			b.WriteByte(' ')
			space = true
		}
	}
	return strings.TrimSpace(b.String())
}

func dupTokens(s string) map[string]struct{} {
	toks := strings.FieldsFunc(strings.ToLower(collapseAcronyms(s)), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	m := make(map[string]struct{}, len(toks))
	for _, t := range toks {
		m[t] = struct{}{}
	}
	return m
}

func numTokens(toks map[string]struct{}) map[string]struct{} {
	out := make(map[string]struct{})
	for t := range toks {
		for _, r := range t {
			if unicode.IsDigit(r) {
				out[t] = struct{}{}
				break
			}
		}
	}
	return out
}

func sameStrSet(a, b map[string]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

func textNearDup(a, b string, thr float64) bool {
	if normDup(a) == normDup(b) {
		return true
	}
	ta, tb := dupTokens(a), dupTokens(b)
	if len(ta) == 0 || len(tb) == 0 {
		return false
	}
	if !sameStrSet(numTokens(ta), numTokens(tb)) {
		return false
	}
	return jaccardSet(ta, tb) >= thr
}

func jaccardSet(a, b map[string]struct{}) float64 {
	inter := 0
	for t := range a {
		if _, ok := b[t]; ok {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 1
	}
	return float64(inter) / float64(union)
}

func canonTarget(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.IndexByte(s, '('); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	return strings.TrimRight(s, "/")
}

func sameTargetLoose(a, b string) bool { return canonTarget(a) == canonTarget(b) }

var fillerHead = map[string]bool{
	"possível": true, "possivel": true, "provável": true, "provavel": true,
	"potencial": true, "aparente": true, "suspeita": true, "suspeito": true,
	"confirmado": true, "confirmada": true,
}

func headToken(s string) string {
	for _, t := range strings.FieldsFunc(strings.ToLower(collapseAcronyms(s)), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}) {
		if !fillerHead[t] {
			return t
		}
	}
	return ""
}

func sameFinding(a, b string) bool {
	if normDup(a) == normDup(b) {
		return true
	}
	ta, tb := dupTokens(a), dupTokens(b)
	if len(ta) == 0 || len(tb) == 0 {
		return false
	}
	if !sameStrSet(numTokens(ta), numTokens(tb)) {
		return false
	}
	j := jaccardSet(ta, tb)
	if j >= 0.8 {
		return true
	}
	return headToken(a) == headToken(b) && j >= 0.4
}

func (s *Store) SearchTraffic(host, contains string, limit int) []Traffic {
	return s.SearchTrafficFor("", host, contains, limit)
}

func (s *Store) SearchTrafficFor(task, host, contains string, limit int) []Traffic {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 {
		limit = 20
	}
	host = strings.ToLower(host)
	contains = strings.ToLower(contains)
	var out []Traffic
	for i := len(s.traffic) - 1; i >= 0 && len(out) < limit; i-- {
		t := s.traffic[i]
		if task != "" && t.TaskID != task {
			continue
		}
		if host != "" && !strings.Contains(strings.ToLower(t.Host), host) {
			continue
		}
		if contains != "" {
			hay := strings.ToLower(t.URL + " " + t.ReqBody + " " + t.RespBody)
			if !strings.Contains(hay, contains) {
				continue
			}
		}
		out = append(out, t)
	}
	return out
}

func (s *Store) GetTraffic(id int64) (Traffic, bool) { return s.GetTrafficFor("", id) }

func (s *Store) GetTrafficFor(task string, id int64) (Traffic, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.traffic {
		if t.ID == id {
			if task != "" && t.TaskID != task {
				return Traffic{}, false
			}
			return t, true
		}
	}
	return Traffic{}, false
}

func (s *Store) Findings() []Finding { return s.FindingsFor("") }

func (s *Store) FindingsFor(task string) []Finding {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Finding, 0, len(s.findings))
	for _, f := range s.findings {
		if task != "" && f.TaskID != task {
			continue
		}
		out = append(out, f)
	}
	return out
}

func (s *Store) PurgeTask(task string) error {
	if task == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	nf := s.findings[:0]
	for _, f := range s.findings {
		if f.TaskID != task {
			nf = append(nf, f)
		}
	}
	s.findings = nf

	nfa := s.facts[:0]
	for _, f := range s.facts {
		if f.TaskID != task {
			nfa = append(nfa, f)
		}
	}
	s.facts = nfa

	nt := s.traffic[:0]
	for _, t := range s.traffic {
		if t.TaskID != task {
			nt = append(nt, t)
		}
	}
	s.traffic = nt

	na := s.assets[:0]
	for _, a := range s.assets {
		if a.TaskID == task {
			delete(s.assetByKey, assetKey(a.TaskID, a.Type, a.Value))
			continue
		}
		na = append(na, a)
	}
	s.assets = na

	nc := s.capabilities[:0]
	for _, c := range s.capabilities {
		if c.TaskID != task {
			nc = append(nc, c)
		}
	}
	s.capabilities = nc

	nh := s.hypotheses[:0]
	for _, h := range s.hypotheses {
		if h.TaskID != task {
			nh = append(nh, h)
		}
	}
	s.hypotheses = nh
	s.hypByID = make(map[string]int, len(s.hypotheses))
	for i, h := range s.hypotheses {
		s.hypByID[h.ID] = i
	}

	// Reescrita ATÔMICA de cada arquivo (temporário + rename): uma queda no meio
	// não zera o arquivo das OUTRAS missões, e o erro é DEVOLVIDO, não engolido.
	err := errors.Join(
		rewriteJSONLAtomic(&s.findingsF, len(s.findings), func(i int) any { return s.findings[i] }),
		rewriteJSONLAtomic(&s.factsF, len(s.facts), func(i int) any { return s.facts[i] }),
		rewriteJSONLAtomic(&s.trafficF, len(s.traffic), func(i int) any { return s.traffic[i] }),
		rewriteJSONLAtomic(&s.assetsF, len(s.assets), func(i int) any { return *s.assets[i] }),
		rewriteJSONLAtomic(&s.capabilitiesF, len(s.capabilities), func(i int) any { return s.capabilities[i] }),
		rewriteJSONLAtomic(&s.hypothesesF, len(s.hypotheses), func(i int) any { return s.hypotheses[i] }),
	)
	avisarRag(s.rag)
	return err
}

func loadJSONL(path string, fn func([]byte)) error {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		cp := make([]byte, len(line))
		copy(cp, line)
		fn(cp)
	}
	return sc.Err()
}

func appendJSON(f *os.File, v any) {
	if f == nil {
		return
	}
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	f.Write(append(b, '\n'))
}

// rewriteJSONLAtomic reescreve o arquivo inteiro sem risco de perda: grava a
// versão nova num temporário, dá fsync e só então RENOMEIA por cima do original
// (troca atômica no mesmo sistema de arquivos). Uma falha a meio caminho deixa o
// original intacto — o pior caso é a operação não surtir efeito, nunca zerar o
// arquivo das outras missões. Reabre o descritor para os appends seguintes e
// DEVOLVE qualquer erro em vez de engoli-lo.
func rewriteJSONLAtomic(fp **os.File, n int, at func(int) any) error {
	f := *fp
	if f == nil {
		return nil
	}
	path := f.Name()
	if path == "" {
		return fmt.Errorf("arquivo sem caminho conhecido; reescrita abortada para não arriscar os dados")
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	fail := func(e error) error {
		tmp.Close()
		os.Remove(tmpName)
		return e
	}
	w := bufio.NewWriter(tmp)
	for i := 0; i < n; i++ {
		b, err := json.Marshal(at(i))
		if err != nil {
			return fail(err)
		}
		if _, err := w.Write(append(b, '\n')); err != nil {
			return fail(err)
		}
	}
	if err := w.Flush(); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	// Fecha o descritor antigo antes de substituir o inode, e reabre em seguida.
	f.Close()
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		if nf, e2 := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); e2 == nil {
			*fp = nf
		}
		return err
	}
	nf, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	*fp = nf
	return nil
}
