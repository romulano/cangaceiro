package store

import (
	"encoding/json"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

type ProxyConfig struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	URL          string `json:"url"`
	HTTPFallback bool   `json:"http_fallback,omitempty"`
	Active       bool   `json:"active"`
	Created      string `json:"created"`
	LastStatus   string `json:"last_status,omitempty"`
	LastTest     string `json:"last_test,omitempty"`
}

type ProxyStore struct {
	mu    sync.Mutex
	path  string
	items []*ProxyConfig
}

func OpenProxies(path string) (*ProxyStore, error) {
	ps := &ProxyStore{path: path}
	if err := loadJSONL(path, func(b []byte) {
		var p ProxyConfig
		if json.Unmarshal(b, &p) == nil && p.ID != "" {
			cp := p
			ps.items = append(ps.items, &cp)
		}
	}); err != nil {
		return nil, err
	}
	return ps, nil
}

func (ps *ProxyStore) save() {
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

func (ps *ProxyStore) sorted() []*ProxyConfig {
	out := make([]*ProxyConfig, len(ps.items))
	copy(out, ps.items)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Created < out[j].Created })
	return out
}

func (ps *ProxyStore) List() []ProxyConfig {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	src := ps.sorted()
	out := make([]ProxyConfig, 0, len(src))
	for _, p := range src {
		out = append(out, *p)
	}
	return out
}

func (ps *ProxyStore) Get(id string) (ProxyConfig, bool) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for _, p := range ps.items {
		if p.ID == id {
			return *p, true
		}
	}
	return ProxyConfig{}, false
}

func (ps *ProxyStore) Active() (ProxyConfig, bool) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for _, p := range ps.items {
		if p.Active {
			return *p, true
		}
	}
	return ProxyConfig{}, false
}

func (ps *ProxyStore) Count() int {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return len(ps.items)
}

func (ps *ProxyStore) Add(p ProxyConfig) ProxyConfig {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	p.ID = genShortID()
	p.Created = time.Now().Format(time.RFC3339)
	if strings.TrimSpace(p.Name) == "" {
		p.Name = hostLabel(p.URL)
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

func (ps *ProxyStore) Update(id string, p ProxyConfig) (ProxyConfig, bool) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for _, q := range ps.items {
		if q.ID == id {
			p.ID = id
			p.Created = q.Created
			p.Active = q.Active
			p.URL = mergeProxyURL(q.URL, p.URL)
			if strings.TrimSpace(p.Name) == "" {
				p.Name = hostLabel(p.URL)
			}
			*q = p
			ps.save()
			return *q, true
		}
	}
	return ProxyConfig{}, false
}

func (ps *ProxyStore) SetActive(id string) bool {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	found := false
	for _, q := range ps.items {
		if q.ID == id {
			found = true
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

func (ps *ProxyStore) Delete(id string) bool {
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

func (ps *ProxyStore) SetTest(id, status string) {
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

func RedactProxyURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return redactUserinfoRaw(raw)
	}
	if u.User == nil {
		return raw
	}
	if _, has := u.User.Password(); !has {
		return raw
	}
	u.User = url.UserPassword(u.User.Username(), "***")
	return strings.Replace(u.String(), "%2A%2A%2A", "***", 1)
}

func redactUserinfoRaw(raw string) string {
	prefix, rest := "", raw
	if i := strings.Index(raw, "://"); i >= 0 {
		prefix, rest = raw[:i+3], raw[i+3:]
	} else if strings.HasPrefix(raw, "//") {
		prefix, rest = "//", raw[2:]
	}
	end := len(rest)
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		end = j
	}
	authority, tail := rest[:end], rest[end:]
	at := strings.LastIndex(authority, "@")
	if at < 0 {
		return raw
	}
	user := authority[:at]
	if c := strings.Index(user, ":"); c >= 0 {
		user = user[:c]
	}
	return prefix + user + ":***" + authority[at:] + tail
}

func mergeProxyURL(oldRaw, newRaw string) string {
	newRaw = strings.TrimSpace(newRaw)
	if newRaw == "" {
		return oldRaw
	}
	nu, err := url.Parse(newRaw)
	if err != nil {
		return newRaw
	}
	newPass, hasNew := "", false
	if nu.User != nil {
		newPass, hasNew = nu.User.Password()
	}
	if hasNew && newPass != "***" {
		return newRaw
	}
	ou, err := url.Parse(strings.TrimSpace(oldRaw))
	if err != nil || ou.User == nil {
		if nu.User != nil {
			nu.User = url.User(nu.User.Username())
		}
		return nu.String()
	}
	oldPass, _ := ou.User.Password()
	user := ""
	if nu.User != nil {
		user = nu.User.Username()
	}
	if user == "" {
		user = ou.User.Username()
	}
	nu.User = url.UserPassword(user, oldPass)
	return nu.String()
}

func hostLabel(raw string) string {
	if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.Host != "" {
		return u.Host
	}
	return "proxy"
}
