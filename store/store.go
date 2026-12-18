package store

import (
	"bufio"
	"encoding/json"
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
}

type Store struct {
	mu sync.Mutex

	cur string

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
}

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	s := &Store{nextTID: 1, nextFID: 1, nextFactID: 1, nextAssetID: 1, nextCapID: 1, assetByKey: map[string]*Asset{}}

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

	var err error
	if s.capabilitiesF, err = os.OpenFile(filepath.Join(dir, "capabilities.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err != nil {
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

func (s *Store) SaveFinding(f Finding) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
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

func (s *Store) PurgeTask(task string) {
	if task == "" {
		return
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
	rewriteJSONL(s.findingsF, len(s.findings), func(i int) any { return s.findings[i] })

	nfa := s.facts[:0]
	for _, f := range s.facts {
		if f.TaskID != task {
			nfa = append(nfa, f)
		}
	}
	s.facts = nfa
	rewriteJSONL(s.factsF, len(s.facts), func(i int) any { return s.facts[i] })

	nt := s.traffic[:0]
	for _, t := range s.traffic {
		if t.TaskID != task {
			nt = append(nt, t)
		}
	}
	s.traffic = nt
	rewriteJSONL(s.trafficF, len(s.traffic), func(i int) any { return s.traffic[i] })

	na := s.assets[:0]
	for _, a := range s.assets {
		if a.TaskID == task {
			delete(s.assetByKey, assetKey(a.TaskID, a.Type, a.Value))
			continue
		}
		na = append(na, a)
	}
	s.assets = na
	rewriteJSONL(s.assetsF, len(s.assets), func(i int) any { return *s.assets[i] })

	nc := s.capabilities[:0]
	for _, c := range s.capabilities {
		if c.TaskID != task {
			nc = append(nc, c)
		}
	}
	s.capabilities = nc
	rewriteJSONL(s.capabilitiesF, len(s.capabilities), func(i int) any { return s.capabilities[i] })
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

func rewriteJSONL(f *os.File, n int, at func(int) any) {
	if f == nil {
		return
	}
	if err := f.Truncate(0); err != nil {
		return
	}
	f.Seek(0, 0)
	for i := 0; i < n; i++ {
		if b, err := json.Marshal(at(i)); err == nil {
			f.Write(append(b, '\n'))
		}
	}
}
