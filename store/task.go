package store

import (
	"encoding/json"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	TaskAwaiting = "awaiting"
	TaskQueued   = "queued"
	TaskRunning  = "running"
	TaskPaused   = "paused"
	TaskDone     = "done"
	TaskFailed   = "failed"
	TaskCanceled = "canceled"
)

// Attachment é um arquivo auxiliar (.json) que o operador anexa à missão —
// ex.: rotas já mapeadas, inventário de hosts, catálogo de endpoints. É PISTA
// para o agente, não instrução: materializado no diretório de trabalho e lido
// sob demanda pelas ferramentas (read_file/bash).
type Attachment struct {
	Name    string `json:"name"`
	Content string `json:"content"`
}

type Task struct {
	ID              string       `json:"id"`
	Name            string       `json:"name,omitempty"`
	Category        string       `json:"category,omitempty"`
	Goal            string       `json:"goal"`
	Description     string       `json:"description,omitempty"`
	Restrictions    string       `json:"restrictions,omitempty"`
	Scope           []string     `json:"scope,omitempty"`
	OutScope        []string     `json:"out_scope,omitempty"`
	Briefing        []Attachment `json:"briefing,omitempty"`
	PromptLang      string       `json:"prompt_lang,omitempty"`
	ProfileID       string       `json:"profile_id,omitempty"`
	UseProxy        bool         `json:"use_proxy,omitempty"`
	UseVPN          bool         `json:"use_vpn,omitempty"`
	Rounds          int          `json:"rounds,omitempty"`
	MaxSteps        int          `json:"max_steps,omitempty"`
	MaxSeconds      int          `json:"max_seconds,omitempty"`
	Workers         int          `json:"workers,omitempty"`
	AutoScopeVhosts bool         `json:"auto_scope_vhosts,omitempty"`
	SkipRewrite     bool         `json:"skip_rewrite,omitempty"`
	UsageLimitPct   float64      `json:"usage_limit_pct,omitempty"`
	UsageCheckEvery int          `json:"usage_check_every,omitempty"`
	UsageStartPct   *float64     `json:"usage_start_pct,omitempty"`
	UsageLastPct    *float64     `json:"usage_last_pct,omitempty"`
	ProposedGoal    string       `json:"proposed_goal,omitempty"`
	Status          string       `json:"status"`
	Error           string       `json:"error,omitempty"`
	Findings        int          `json:"findings"`
	Created         string       `json:"created"`
	Started         string       `json:"started,omitempty"`
	Finished        string       `json:"finished,omitempty"`
	Archived        bool         `json:"archived,omitempty"`
}

type TaskStore struct {
	mu    sync.Mutex
	path  string
	items []*Task
}

func OpenTasks(path string) (*TaskStore, error) {
	ts := &TaskStore{path: path}
	dirty := false
	if err := loadJSONL(path, func(b []byte) {
		var t Task
		if json.Unmarshal(b, &t) == nil && t.ID != "" {
			if t.Status == TaskRunning {
				t.Status = TaskFailed
				t.Error = "interrompida (servidor reiniciado)"
				dirty = true
			}
			cp := t
			ts.items = append(ts.items, &cp)
		}
	}); err != nil {
		return nil, err
	}
	if dirty {
		ts.save()
	}
	return ts, nil
}

func (ts *TaskStore) save() {
	tmp := ts.path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return
	}
	enc := json.NewEncoder(f)
	for _, t := range ts.items {
		_ = enc.Encode(t)
	}
	f.Close()
	_ = os.Rename(tmp, ts.path)
}

func (ts *TaskStore) List() []Task {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	out := make([]Task, 0, len(ts.items))
	for _, t := range ts.items {
		out = append(out, *t)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Created > out[j].Created })
	return out
}

func (ts *TaskStore) Get(id string) (Task, bool) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	for _, t := range ts.items {
		if t.ID == id {
			return *t, true
		}
	}
	return Task{}, false
}

func (ts *TaskStore) Counts() (pending, total int) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	for _, t := range ts.items {
		if t.Archived {
			continue
		}
		total++
		if t.Status == TaskQueued || t.Status == TaskAwaiting {
			pending++
		}
	}
	return
}

func (ts *TaskStore) Add(t Task) Task {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	t.ID = genShortID()
	t.Created = time.Now().Format(time.RFC3339)
	t.Status = TaskAwaiting
	t.Error = ""
	t.Started, t.Finished = "", ""
	cp := t
	ts.items = append(ts.items, &cp)
	ts.save()
	return cp
}

func (ts *TaskStore) NextQueued() (Task, bool) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	var best *Task
	for _, t := range ts.items {
		if t.Archived || t.Status != TaskQueued {
			continue
		}
		if best == nil || t.Created < best.Created {
			best = t
		}
	}
	if best == nil {
		return Task{}, false
	}
	return *best, true
}

func (ts *TaskStore) SetProposed(id, proposed string) bool {
	return ts.mutate(id, func(t *Task) {
		if t.Status == TaskAwaiting {
			t.ProposedGoal = proposed
		}
	})
}

func (ts *TaskStore) ConfirmStart(id, goal string) (string, bool) {
	var eff string
	ok := ts.mutate(id, func(t *Task) {
		if t.Status != TaskAwaiting {
			return
		}
		if g := strings.TrimSpace(goal); g != "" {
			t.Goal = g
		}
		t.ProposedGoal = ""
		t.Status = TaskQueued
		eff = t.Goal
	})
	return eff, ok && eff != ""
}

func (ts *TaskStore) mutate(id string, fn func(*Task)) bool {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	for _, t := range ts.items {
		if t.ID == id {
			fn(t)
			ts.save()
			return true
		}
	}
	return false
}

func (ts *TaskStore) MarkRunning(id string) bool {
	return ts.mutate(id, func(t *Task) {
		t.Status = TaskRunning
		t.Error = ""
		t.Started = time.Now().Format(time.RFC3339)
		t.Finished = ""
	})
}

func (ts *TaskStore) Finish(id, status, errMsg string, findings int) bool {
	return ts.mutate(id, func(t *Task) {
		t.Status = status
		t.Error = errMsg
		t.Findings = findings
		t.Finished = time.Now().Format(time.RFC3339)
	})
}

func (ts *TaskStore) Requeue(id string) bool {
	return ts.mutate(id, func(t *Task) {
		t.Status = TaskQueued
		t.Error = ""
		t.Started, t.Finished = "", ""
		t.Archived = false
		t.UsageStartPct, t.UsageLastPct = nil, nil
	})
}

func (ts *TaskStore) Pause(id string) (wasQueued bool, found bool) {
	ts.mutate(id, func(t *Task) {
		found = true
		if t.Status == TaskQueued {
			t.Status = TaskPaused
			t.Finished = ""
			wasQueued = true
		}
	})
	return
}

func (ts *TaskStore) Resume(id string) bool {
	ok := false
	ts.mutate(id, func(t *Task) {
		if t.Status == TaskPaused {
			t.Status = TaskQueued
			t.Error, t.Started, t.Finished = "", "", ""
			t.Archived = false
			ok = true
		}
	})
	return ok
}

func (ts *TaskStore) Update(id string, patch func(*Task)) bool {
	return ts.mutate(id, patch)
}

func (ts *TaskStore) Cancel(id string) (Task, bool) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	for _, t := range ts.items {
		if t.ID == id {
			if t.Status == TaskQueued || t.Status == TaskPaused || t.Status == TaskAwaiting {
				t.Status = TaskCanceled
				t.ProposedGoal = ""
				t.Finished = time.Now().Format(time.RFC3339)
				ts.save()
			}
			return *t, true
		}
	}
	return Task{}, false
}

func (ts *TaskStore) SetArchived(id string, archived bool) bool {
	return ts.mutate(id, func(t *Task) { t.Archived = archived })
}

func (ts *TaskStore) Delete(id string) bool {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	for i, t := range ts.items {
		if t.ID == id {
			ts.items = append(ts.items[:i], ts.items[i+1:]...)
			ts.save()
			return true
		}
	}
	return false
}
