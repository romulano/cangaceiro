package store

import (
	"encoding/json"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	SkillWorker  = "worker"
	SkillPlanner = "planner"
	SkillBoth    = "both"
)

type Skill struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Description   string   `json:"description"`
	License       string   `json:"license,omitempty"`
	Compatibility string   `json:"compatibility,omitempty"`
	Scope         string   `json:"scope,omitempty"`
	Body          string   `json:"body"`
	MCP           []string `json:"mcp,omitempty"`
	Enabled       bool     `json:"enabled"`
	Created       string   `json:"created"`
	Updated       string   `json:"updated,omitempty"`
}

type SkillStore struct {
	mu    sync.Mutex
	path  string
	items []*Skill
}

func OpenSkills(path string) (*SkillStore, error) {
	ss := &SkillStore{path: path}
	if err := loadJSONL(path, func(b []byte) {
		var s Skill
		if json.Unmarshal(b, &s) == nil && s.ID != "" {
			cp := s
			ss.items = append(ss.items, &cp)
		}
	}); err != nil {
		return nil, err
	}
	return ss, nil
}

func (ss *SkillStore) save() {
	tmp := ss.path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return
	}
	enc := json.NewEncoder(f)
	for _, s := range ss.items {
		_ = enc.Encode(s)
	}
	f.Close()
	_ = os.Rename(tmp, ss.path)
}

func (ss *SkillStore) sorted() []*Skill {
	out := make([]*Skill, len(ss.items))
	copy(out, ss.items)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (ss *SkillStore) List() []Skill {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	src := ss.sorted()
	out := make([]Skill, 0, len(src))
	for _, s := range src {
		out = append(out, *s)
	}
	return out
}

func (ss *SkillStore) Get(id string) (Skill, bool) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	for _, s := range ss.items {
		if s.ID == id {
			return *s, true
		}
	}
	return Skill{}, false
}

func (ss *SkillStore) Count() int {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return len(ss.items)
}

var reSkillName = regexp.MustCompile(`[^a-z0-9-]+`)

func SanitizeSkillName(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	n = reSkillName.ReplaceAllString(n, "-")
	n = strings.Trim(n, "-")
	for strings.Contains(n, "--") {
		n = strings.ReplaceAll(n, "--", "-")
	}
	if len(n) > 64 {
		n = strings.Trim(n[:64], "-")
	}
	return n
}

func normScope(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case SkillPlanner:
		return SkillPlanner
	case SkillBoth:
		return SkillBoth
	default:
		return SkillWorker
	}
}

// HasName diz se já existe uma skill com esse nome (para seed idempotente).
func (ss *SkillStore) HasName(name string) bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.nameTaken(SanitizeSkillName(name), "")
}

func (ss *SkillStore) nameTaken(name, exceptID string) bool {
	for _, s := range ss.items {
		if s.Name == name && s.ID != exceptID {
			return true
		}
	}
	return false
}

func (ss *SkillStore) Add(s Skill) Skill {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	s.ID = genShortID()
	s.Created = time.Now().Format(time.RFC3339)
	s.Updated = s.Created
	s.Name = SanitizeSkillName(s.Name)
	if s.Name == "" {
		s.Name = "skill-" + s.ID[:6]
	}
	s.Scope = normScope(s.Scope)
	s.Name = ss.uniqueName(s.Name, s.ID)
	cp := s
	ss.items = append(ss.items, &cp)
	ss.save()
	return cp
}

func (ss *SkillStore) uniqueName(name, id string) string {
	if !ss.nameTaken(name, id) {
		return name
	}
	base := name
	if len(base) > 60 {
		base = strings.Trim(base[:60], "-")
	}
	for i := 2; ; i++ {
		cand := base + "-" + strconv.Itoa(i)
		if !ss.nameTaken(cand, id) {
			return cand
		}
	}
}

func (ss *SkillStore) Update(id string, s Skill) (Skill, bool) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	for _, q := range ss.items {
		if q.ID == id {
			name := SanitizeSkillName(s.Name)
			if name == "" {
				name = q.Name
			}
			q.Name = ss.uniqueName(name, id)
			q.Description = s.Description
			q.License = s.License
			q.Compatibility = s.Compatibility
			q.Scope = normScope(s.Scope)
			q.Body = s.Body
			q.MCP = s.MCP
			q.Updated = time.Now().Format(time.RFC3339)
			ss.save()
			return *q, true
		}
	}
	return Skill{}, false
}

func (ss *SkillStore) SetEnabled(id string, enabled bool) bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	for _, q := range ss.items {
		if q.ID == id {
			q.Enabled = enabled
			q.Updated = time.Now().Format(time.RFC3339)
			ss.save()
			return true
		}
	}
	return false
}

func (ss *SkillStore) Delete(id string) bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	for i, q := range ss.items {
		if q.ID == id {
			ss.items = append(ss.items[:i], ss.items[i+1:]...)
			ss.save()
			return true
		}
	}
	return false
}

func (ss *SkillStore) Guidance(role string) string {
	role = normScope(role)
	ss.mu.Lock()
	defer ss.mu.Unlock()
	var picked []*Skill
	for _, s := range ss.sorted() {
		if !s.Enabled {
			continue
		}
		if s.Scope == SkillBoth || s.Scope == role {
			picked = append(picked, s)
		}
	}
	if len(picked) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("== SKILLS CARREGADAS (instruções adicionais do operador — siga-as quando o gatilho se aplicar) ==\n")
	for _, s := range picked {
		b.WriteString("\n### ")
		b.WriteString(s.Name)
		if strings.TrimSpace(s.Description) != "" {
			b.WriteString(" — ")
			b.WriteString(strings.TrimSpace(s.Description))
		}
		b.WriteString("\n")
		if body := strings.TrimSpace(s.Body); body != "" {
			b.WriteString(body)
			b.WriteString("\n")
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func ParseSkillDoc(text string) Skill {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	var sk Skill
	body := text
	if strings.HasPrefix(strings.TrimLeft(text, "\n"), "---\n") {
		t := strings.TrimLeft(text, "\n")
		rest := t[len("---\n"):]
		if end := strings.Index(rest, "\n---"); end >= 0 {
			front := rest[:end]
			after := rest[end+len("\n---"):]
			after = strings.TrimPrefix(after, "\n")
			body = strings.TrimPrefix(after, "\n")
			for _, line := range strings.Split(front, "\n") {
				k, v, ok := splitKV(line)
				if !ok {
					continue
				}
				switch k {
				case "name":
					sk.Name = v
				case "description":
					sk.Description = v
				case "license":
					sk.License = v
				case "compatibility", "compat":
					sk.Compatibility = v
				case "scope", "agent", "visibility":
					sk.Scope = v
				}
			}
		}
	}
	sk.Body = strings.TrimSpace(body)
	if strings.TrimSpace(sk.Name) == "" {
		if h := firstHeading(sk.Body); h != "" {
			sk.Name = h
		}
	}
	if strings.TrimSpace(sk.Description) == "" {
		sk.Description = firstParagraph(sk.Body)
	}
	return sk
}

func splitKV(line string) (key, val string, ok bool) {
	i := strings.Index(line, ":")
	if i <= 0 {
		return "", "", false
	}
	key = strings.ToLower(strings.TrimSpace(line[:i]))
	val = strings.TrimSpace(line[i+1:])
	val = strings.Trim(val, "\"'")
	if key == "" {
		return "", "", false
	}
	return key, val, true
}

func firstHeading(body string) string {
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") {
			return strings.TrimSpace(strings.TrimLeft(line, "# "))
		}
	}
	return ""
}

func firstParagraph(body string) string {
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(line) > 200 {
			line = line[:200]
		}
		return line
	}
	return ""
}

func (s Skill) ExportDoc() string {
	var b strings.Builder
	b.WriteString("---\n")
	b.WriteString("name: " + s.Name + "\n")
	if s.Description != "" {
		b.WriteString("description: " + s.Description + "\n")
	}
	if s.License != "" {
		b.WriteString("license: " + s.License + "\n")
	}
	if s.Compatibility != "" {
		b.WriteString("compatibility: " + s.Compatibility + "\n")
	}
	if s.Scope != "" {
		b.WriteString("scope: " + s.Scope + "\n")
	}
	b.WriteString("---\n\n")
	b.WriteString(strings.TrimSpace(s.Body))
	b.WriteString("\n")
	return b.String()
}
