package store

import (
	"encoding/json"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

type VPNConfig struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Dir        string `json:"dir"`
	UpCmd      string `json:"up_cmd,omitempty"`
	DownCmd    string `json:"down_cmd,omitempty"`
	StatusCmd  string `json:"status_cmd,omitempty"`
	Active     bool   `json:"active"`
	Created    string `json:"created"`
	LastStatus string `json:"last_status,omitempty"`
	LastTest   string `json:"last_test,omitempty"`
}

func (v *VPNConfig) Defaults() {
	if strings.TrimSpace(v.UpCmd) == "" {
		v.UpCmd = "./vpn.sh up"
	}
	if strings.TrimSpace(v.DownCmd) == "" {
		v.DownCmd = "./vpn.sh down"
	}
	if strings.TrimSpace(v.StatusCmd) == "" {
		v.StatusCmd = "./vpn.sh status"
	}
}

type VpnStore struct {
	mu    sync.Mutex
	path  string
	items []*VPNConfig
}

func OpenVPNs(path string) (*VpnStore, error) {
	vs := &VpnStore{path: path}
	if err := loadJSONL(path, func(b []byte) {
		var v VPNConfig
		if json.Unmarshal(b, &v) == nil && v.ID != "" {
			cp := v
			vs.items = append(vs.items, &cp)
		}
	}); err != nil {
		return nil, err
	}
	return vs, nil
}

func (vs *VpnStore) save() {
	tmp := vs.path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return
	}
	enc := json.NewEncoder(f)
	for _, v := range vs.items {
		_ = enc.Encode(v)
	}
	f.Close()
	_ = os.Rename(tmp, vs.path)
}

func (vs *VpnStore) sorted() []*VPNConfig {
	out := make([]*VPNConfig, len(vs.items))
	copy(out, vs.items)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Created < out[j].Created })
	return out
}

func (vs *VpnStore) List() []VPNConfig {
	vs.mu.Lock()
	defer vs.mu.Unlock()
	src := vs.sorted()
	out := make([]VPNConfig, 0, len(src))
	for _, v := range src {
		out = append(out, *v)
	}
	return out
}

func (vs *VpnStore) Get(id string) (VPNConfig, bool) {
	vs.mu.Lock()
	defer vs.mu.Unlock()
	for _, v := range vs.items {
		if v.ID == id {
			return *v, true
		}
	}
	return VPNConfig{}, false
}

func (vs *VpnStore) Active() (VPNConfig, bool) {
	vs.mu.Lock()
	defer vs.mu.Unlock()
	for _, v := range vs.items {
		if v.Active {
			return *v, true
		}
	}
	return VPNConfig{}, false
}

func (vs *VpnStore) Count() int {
	vs.mu.Lock()
	defer vs.mu.Unlock()
	return len(vs.items)
}

func (vs *VpnStore) Add(v VPNConfig) VPNConfig {
	vs.mu.Lock()
	defer vs.mu.Unlock()
	v.ID = genShortID()
	v.Created = time.Now().Format(time.RFC3339)
	v.Defaults()
	if strings.TrimSpace(v.Name) == "" {
		v.Name = v.Dir
	}
	if len(vs.items) == 0 {
		v.Active = true
	}
	if v.Active {
		for _, q := range vs.items {
			q.Active = false
		}
	}
	cp := v
	vs.items = append(vs.items, &cp)
	vs.save()
	return cp
}

func (vs *VpnStore) Update(id string, v VPNConfig) (VPNConfig, bool) {
	vs.mu.Lock()
	defer vs.mu.Unlock()
	for _, q := range vs.items {
		if q.ID == id {
			v.ID = id
			v.Created = q.Created
			v.Active = q.Active
			v.Defaults()
			if strings.TrimSpace(v.Name) == "" {
				v.Name = v.Dir
			}
			*q = v
			vs.save()
			return *q, true
		}
	}
	return VPNConfig{}, false
}

func (vs *VpnStore) SetActive(id string) bool {
	vs.mu.Lock()
	defer vs.mu.Unlock()
	found := false
	for _, q := range vs.items {
		if q.ID == id {
			found = true
		}
	}
	if !found {
		return false
	}
	for _, q := range vs.items {
		q.Active = q.ID == id
	}
	vs.save()
	return true
}

func (vs *VpnStore) Delete(id string) bool {
	vs.mu.Lock()
	defer vs.mu.Unlock()
	idx, wasActive := -1, false
	for i, q := range vs.items {
		if q.ID == id {
			idx, wasActive = i, q.Active
			break
		}
	}
	if idx < 0 {
		return false
	}
	vs.items = append(vs.items[:idx], vs.items[idx+1:]...)
	if wasActive && len(vs.items) > 0 {
		vs.items[0].Active = true
	}
	vs.save()
	return true
}

func (vs *VpnStore) SetTest(id, status string) {
	vs.mu.Lock()
	defer vs.mu.Unlock()
	for _, q := range vs.items {
		if q.ID == id {
			q.LastStatus = status
			q.LastTest = time.Now().Format(time.RFC3339)
			vs.save()
			return
		}
	}
}
