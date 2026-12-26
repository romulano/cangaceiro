package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

type LLMProfile struct {
	ID              string  `json:"id"`
	Name            string  `json:"name"`
	Format          string  `json:"format"`
	Model           string  `json:"model"`
	Effort          string  `json:"effort,omitempty"`
	Role            string  `json:"role,omitempty"`
	BaseURL         string  `json:"base_url"`
	Corrector       string  `json:"corrector,omitempty"`
	CorrectorEffort string  `json:"corrector_effort,omitempty"`
	APIKey          string  `json:"api_key,omitempty"`
	MaxTokens       int     `json:"max_tokens,omitempty"`
	RatePerSec      float64 `json:"rate_per_sec,omitempty"`
	RatePerMin      int     `json:"rate_per_min,omitempty"`
	ContextK        int     `json:"context_k,omitempty"`
	Priority        int     `json:"priority,omitempty"`
	Streaming       bool    `json:"streaming"`
	Active          bool    `json:"active"`
	Created         string  `json:"created"`
	LastStatus      string  `json:"last_status,omitempty"`
	LastTest        string  `json:"last_test,omitempty"`
}

type ProfileStore struct {
	mu    sync.Mutex
	path  string
	items []*LLMProfile
}

func genShortID() string {
	b := make([]byte, 5)
	if _, err := rand.Read(b); err != nil {
		return time.Now().Format("150405.000")
	}
	return hex.EncodeToString(b)
}

func normRole(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "planner":
		return "planner"
	case "worker":
		return "worker"
	case "forja":
		return "forja"
	case "escrivao", "escrivão":
		return "escrivao"
	default:
		return "both"
	}
}

// ByRoleExact devolve o primeiro perfil cujo papel casa EXATAMENTE com role
// (ex.: "forja", "escrivao"), ignorando os "both"/"" genéricos. É assim que a forja
// e o escrivão acham a LLM dedicada a eles; sem nenhuma, o chamador cai na LLM corrente.
func (ps *ProfileStore) ByRoleExact(role string) (LLMProfile, bool) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for _, p := range ps.items {
		if p.Role == role {
			return *p, true
		}
	}
	return LLMProfile{}, false
}

func OpenProfiles(path string) (*ProfileStore, error) {
	ps := &ProfileStore{path: path}
	if err := loadJSONL(path, func(b []byte) {
		var p LLMProfile
		if json.Unmarshal(b, &p) == nil && p.ID != "" {
			cp := p
			ps.items = append(ps.items, &cp)
		}
	}); err != nil {
		return nil, err
	}
	return ps, nil
}

func (ps *ProfileStore) save() {
	tmp := ps.path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return
	}
	enc := json.NewEncoder(f)
	for _, p := range ps.items {
		_ = enc.Encode(p)
	}
	f.Close()
	_ = os.Rename(tmp, ps.path)
}

func (ps *ProfileStore) sorted() []*LLMProfile {
	out := make([]*LLMProfile, len(ps.items))
	copy(out, ps.items)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority > out[j].Priority
		}
		return out[i].Created < out[j].Created
	})
	return out
}

func (ps *ProfileStore) List() []LLMProfile {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	src := ps.sorted()
	out := make([]LLMProfile, 0, len(src))
	for _, p := range src {
		out = append(out, *p)
	}
	return out
}

func (ps *ProfileStore) Get(id string) (LLMProfile, bool) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for _, p := range ps.items {
		if p.ID == id {
			return *p, true
		}
	}
	return LLMProfile{}, false
}

func (ps *ProfileStore) Active() (LLMProfile, bool) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for _, p := range ps.items {
		if p.Active {
			return *p, true
		}
	}
	return LLMProfile{}, false
}

// Primary é o perfil que vale quando ninguém escolheu um: o ativo ou, sem ativo,
// o primeiro da lista (prioridade, depois o mais antigo). As flags/.env só
// semeiam o primeiro cadastro; depois disso, quem manda é o cadastro.
func (ps *ProfileStore) Primary() (LLMProfile, bool) {
	if p, ok := ps.Active(); ok {
		return p, true
	}
	if l := ps.List(); len(l) > 0 {
		return l[0], true
	}
	return LLMProfile{}, false
}

func (ps *ProfileStore) Count() int {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return len(ps.items)
}

func (ps *ProfileStore) Add(p LLMProfile) LLMProfile {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	p.ID = genShortID()
	p.Created = time.Now().Format(time.RFC3339)
	if p.Format == "" {
		p.Format = "openai"
	}
	p.Role = normRole(p.Role)
	if p.MaxTokens <= 0 {
		p.MaxTokens = 16384
	}
	if len(ps.items) == 0 {
		p.Active = true
	}
	if p.Active {
		for _, q := range ps.items {
			q.Active = false
		}
	}
	cp := p
	ps.items = append(ps.items, &cp)
	ps.save()
	return cp
}

func (ps *ProfileStore) Update(id string, p LLMProfile) (LLMProfile, bool) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for _, q := range ps.items {
		if q.ID == id {
			created, oldKey, active := q.Created, q.APIKey, q.Active
			p.ID = id
			p.Created = created
			p.Active = active
			if p.Format == "" {
				p.Format = "openai"
			}
			p.Role = normRole(p.Role)
			if p.MaxTokens <= 0 {
				p.MaxTokens = 16384
			}
			if p.APIKey == "" {
				p.APIKey = oldKey
			}
			*q = p
			ps.save()
			return *q, true
		}
	}
	return LLMProfile{}, false
}

func (ps *ProfileStore) SetActive(id string) bool {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	// Confere a existência ANTES de mutar: um id inexistente não pode zerar o
	// perfil ativo atual (a varredura antiga desativava todos e só então via que
	// não havia a quem ativar, deixando o store sem perfil ativo).
	found := false
	for _, q := range ps.items {
		if q.ID == id {
			found = true
			break
		}
	}
	if !found {
		return false
	}
	for _, q := range ps.items {
		q.Active = q.ID == id
	}
	ps.save()
	return true
}

func (ps *ProfileStore) Delete(id string) bool {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	idx, wasActive := -1, false
	for i, q := range ps.items {
		if q.ID == id {
			idx, wasActive = i, q.Active
			break
		}
	}
	if idx < 0 {
		return false
	}
	ps.items = append(ps.items[:idx], ps.items[idx+1:]...)
	if wasActive && len(ps.items) > 0 {
		ps.items[0].Active = true
	}
	ps.save()
	return true
}

func (ps *ProfileStore) SetTest(id, status string) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for _, q := range ps.items {
		if q.ID == id {
			q.LastStatus = status
			q.LastTest = time.Now().Format(time.RFC3339)
			ps.save()
			return
		}
	}
}
