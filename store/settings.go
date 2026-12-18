package store

import (
	"encoding/json"
	"os"
	"sync"
)

type Settings struct {
	LLMFailover bool `json:"llm_failover"`
}

type SettingsStore struct {
	mu   sync.Mutex
	path string
	cur  Settings
}

func OpenSettings(path string) (*SettingsStore, error) {
	ss := &SettingsStore{path: path}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return ss, nil
		}
		return nil, err
	}
	_ = json.Unmarshal(b, &ss.cur)
	return ss, nil
}

func (ss *SettingsStore) Get() Settings {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.cur
}

func (ss *SettingsStore) Update(fn func(*Settings)) Settings {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	fn(&ss.cur)
	ss.save()
	return ss.cur
}

func (ss *SettingsStore) save() {
	tmp := ss.path + ".tmp"
	b, err := json.MarshalIndent(ss.cur, "", "  ")
	if err != nil {
		return
	}
	if os.WriteFile(tmp, b, 0o644) == nil {
		_ = os.Rename(tmp, ss.path)
	}
}
