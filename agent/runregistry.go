package agent

import (
	"context"
	"sort"
	"sync"
	"time"
)

// RunRegistry rastreia os runs (workers) ATIVOS de uma missão e permite
// cancelar UM deles individualmente — sem passar pelo planner/chat e sem
// derrubar a missão inteira. É compartilhado entre a Mission (que registra e
// remove cada run) e o Server (que lista e cancela), no mesmo espírito do
// NoteBox. Cancelar um run só cancela o context daquele worker: ele retorna
// como "interrompido" (sem veredito), sem registrar refutação falsa.
type RunRegistry struct {
	mu   sync.Mutex
	runs map[string]*runEntry
}

type runEntry struct {
	tag     string
	step    string
	hyp     string
	started time.Time
	cancel  context.CancelFunc
	killed  bool
}

// RunInfo é a visão somente-leitura de um run ativo, para a API/UI.
type RunInfo struct {
	Tag     string `json:"tag"`
	Step    string `json:"step"`
	Hyp     string `json:"hyp"`
	Started string `json:"started"`
	Elapsed int    `json:"elapsed_s"`
	Killed  bool   `json:"killed"`
}

func NewRunRegistry() *RunRegistry { return &RunRegistry{runs: map[string]*runEntry{}} }

// add registra um run ativo. tag vazia (hipótese única, sem worker nomeado) é
// ignorada — nesse caso o cancelamento da missão já basta.
func (r *RunRegistry) add(tag, step, hyp string, cancel context.CancelFunc) {
	if r == nil || tag == "" {
		return
	}
	r.mu.Lock()
	r.runs[tag] = &runEntry{tag: tag, step: step, hyp: hyp, started: time.Now(), cancel: cancel}
	r.mu.Unlock()
}

func (r *RunRegistry) remove(tag string) {
	if r == nil || tag == "" {
		return
	}
	r.mu.Lock()
	delete(r.runs, tag)
	r.mu.Unlock()
}

// List devolve os runs ativos, do mais antigo para o mais novo.
func (r *RunRegistry) List() []RunInfo {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]RunInfo, 0, len(r.runs))
	for _, e := range r.runs {
		out = append(out, RunInfo{
			Tag: e.tag, Step: e.step, Hyp: e.hyp,
			Started: e.started.Format(time.RFC3339),
			Elapsed: int(time.Since(e.started).Seconds()),
			Killed:  e.killed,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Started < out[j].Started })
	return out
}

// Cancel força a parada de UM run pela tag. Devolve false se a tag não existir
// (run já terminou ou nunca existiu).
func (r *RunRegistry) Cancel(tag string) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	e, ok := r.runs[tag]
	if ok {
		e.killed = true
	}
	r.mu.Unlock()
	if !ok {
		return false
	}
	e.cancel()
	return true
}

// CancelAll para todos os runs ativos e devolve as tags canceladas.
func (r *RunRegistry) CancelAll() []string {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	ents := make([]*runEntry, 0, len(r.runs))
	for _, e := range r.runs {
		e.killed = true
		ents = append(ents, e)
	}
	r.mu.Unlock()
	tags := make([]string, 0, len(ents))
	for _, e := range ents {
		e.cancel()
		tags = append(tags, e.tag)
	}
	sort.Strings(tags)
	return tags
}
