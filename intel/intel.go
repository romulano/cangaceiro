package intel

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"cangaceiro/store"
)

type Source struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	URL        string   `json:"url"`
	Kind       string   `json:"kind"`
	Tags       []string `json:"tags,omitempty"`
	Enabled    bool     `json:"enabled"`
	AddedAt    string   `json:"added_at"`
	LastFetch  string   `json:"last_fetch,omitempty"`
	LastStatus string   `json:"last_status,omitempty"`
	ItemCount  int      `json:"item_count"`
}

type Item struct {
	ID        string   `json:"id"`
	Source    string   `json:"source"`
	Title     string   `json:"title"`
	URL       string   `json:"url"`
	Summary   string   `json:"summary,omitempty"`
	Published string   `json:"published,omitempty"`
	FetchedAt string   `json:"fetched_at"`
	CVEs      []string `json:"cves,omitempty"`
	Tags      []string `json:"tags,omitempty"`
}

var reCVE = regexp.MustCompile(`(?i)CVE-\d{4}-\d{3,7}`)

func ExtractCVEs(text ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range text {
		for _, m := range reCVE.FindAllString(t, -1) {
			u := strings.ToUpper(m)
			if !seen[u] {
				seen[u] = true
				out = append(out, u)
			}
		}
	}
	return out
}

type Store struct {
	mu       sync.Mutex
	dir      string
	sources  []Source
	items    []Item
	itemSeen map[string]bool
	rag      store.Rag
}

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, itemSeen: map[string]bool{}}
	loadJSONL(filepath.Join(dir, "intel_sources.jsonl"), func(b []byte) {
		var src Source
		if json.Unmarshal(b, &src) == nil && src.ID != "" {
			s.sources = append(s.sources, src)
		}
	})
	loadJSONL(filepath.Join(dir, "intel_items.jsonl"), func(b []byte) {
		var it Item
		if json.Unmarshal(b, &it) == nil && it.ID != "" {
			s.items = append(s.items, it)
			s.itemSeen[itemKey(it)] = true
		}
	})
	return s, nil
}

func itemKey(it Item) string {
	if it.URL != "" {
		return "u:" + strings.ToLower(it.URL)
	}
	return "t:" + strings.ToLower(strings.TrimSpace(it.Title))
}

func newID(prefix string) string {
	return fmt.Sprintf("%s_%x", prefix, time.Now().UnixNano())
}

func nowISO() string { return time.Now().Format(time.RFC3339) }

func (s *Store) AddSource(name, url, kind string, tags []string) (Source, error) {
	url = strings.TrimSpace(url)
	if url == "" {
		return Source{}, fmt.Errorf("url vazia")
	}
	if kind == "" {
		kind = "auto"
	}
	if name == "" {
		name = url
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.sources {
		if strings.EqualFold(x.URL, url) {
			return x, fmt.Errorf("fonte já existe")
		}
	}
	src := Source{ID: newID("src"), Name: name, URL: url, Kind: kind, Tags: tags, Enabled: true, AddedAt: nowISO()}
	s.sources = append(s.sources, src)
	s.rewriteSources()
	return src, nil
}

func (s *Store) DeleteSource(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, x := range s.sources {
		if x.ID == id {
			s.sources = append(s.sources[:i], s.sources[i+1:]...)
			s.rewriteSources()
			return true
		}
	}
	return false
}

func (s *Store) SetEnabled(id string, on bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.sources {
		if s.sources[i].ID == id {
			s.sources[i].Enabled = on
			s.rewriteSources()
			return true
		}
	}
	return false
}

func (s *Store) Sources() []Source {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Source, len(s.sources))
	copy(out, s.sources)
	return out
}

func (s *Store) EnabledSources() []Source {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Source
	for _, x := range s.sources {
		if x.Enabled {
			out = append(out, x)
		}
	}
	return out
}

func (s *Store) MarkFetched(id, status string, added int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.sources {
		if s.sources[i].ID == id {
			s.sources[i].LastFetch = nowISO()
			s.sources[i].LastStatus = status
			s.sources[i].ItemCount += added
			s.rewriteSources()
			return
		}
	}
}

func (s *Store) SaveItems(items []Item) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	var f *os.File
	if s.rag == nil {
		f, _ = os.OpenFile(filepath.Join(s.dir, "intel_items.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	}
	defer func() {
		if f != nil {
			f.Close()
		}
	}()
	added := 0
	for _, it := range items {
		if it.ID == "" {
			it.ID = newID("itm")
		}
		if it.FetchedAt == "" {
			it.FetchedAt = nowISO()
		}
		k := itemKey(it)
		if s.itemSeen[k] {
			continue
		}
		s.itemSeen[k] = true
		s.items = append(s.items, it)
		if s.rag != nil {
			s.rag.Anotar(IDExterno(it), it)
		}
		if f != nil {
			if b, err := json.Marshal(it); err == nil {
				f.Write(append(b, '\n'))
			}
		}
		added++
	}
	return added
}

func (s *Store) Items(limit int) []Item {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Item, len(s.items))
	copy(out, s.items)
	sort.SliceStable(out, func(i, j int) bool { return out[i].FetchedAt > out[j].FetchedAt })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (s *Store) Search(query string, limit int) []Item {
	terms := strings.Fields(strings.ToLower(query))
	s.mu.Lock()
	all := make([]Item, len(s.items))
	copy(all, s.items)
	s.mu.Unlock()
	sort.SliceStable(all, func(i, j int) bool { return all[i].FetchedAt > all[j].FetchedAt })
	var out []Item
	for _, it := range all {
		hay := strings.ToLower(it.Title + " " + it.Summary + " " + strings.Join(it.CVEs, " ") + " " + strings.Join(it.Tags, " ") + " " + it.Source + " " + it.URL)
		ok := true
		for _, t := range terms {
			if !strings.Contains(hay, t) {
				ok = false
				break
			}
		}
		if ok {
			out = append(out, it)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out
}

func (s *Store) Counts() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sources), len(s.items)
}

func (s *Store) rewriteSources() {
	tmp := filepath.Join(s.dir, "intel_sources.jsonl.tmp")
	f, err := os.Create(tmp)
	if err != nil {
		return
	}
	for _, src := range s.sources {
		if b, err := json.Marshal(src); err == nil {
			f.Write(append(b, '\n'))
		}
	}
	f.Close()
	os.Rename(tmp, filepath.Join(s.dir, "intel_sources.jsonl"))
}

func loadJSONL(path string, fn func([]byte)) {
	f, err := os.Open(path)
	if err != nil {
		return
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
}
