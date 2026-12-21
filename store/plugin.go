package store

import (
	"encoding/json"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Plugin é uma ferramenta EXTERNA do arsenal (um binário/projeto de terceiros que
// o agente roda no host via `bash`, dentro do ESCOPO e pelo proxy) ou uma FONTE de
// conhecimento/inteligência para ingerir. Diferente do arsenal interno (programas/,
// reimplementações em Go), o plugin aponta para um projeto de fora — por isso guarda
// a página do GitHub (Repo), como instalar (Install) e como o agente a usa (Invoke).
// Quando HABILITADO, o plugin entra na seção "ARSENAL EXTERNO" do prompt da tarefa,
// no escopo escolhido (worker/planner/both); desabilitado, some do radar da IA.
type Plugin struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Category    string   `json:"category"`           // recon|ad|secrets|cloud|sca|deserial|pivot|c2|crack|api|knowledge|intel|mobile|exploit
	Domain      string   `json:"domain,omitempty"`   // domínio do MAPA (active-directory, nuvem, injecao, ...)
	Description string   `json:"description"`        // o que faz, 1 frase
	Repo        string   `json:"repo"`               // página do GitHub (para abrir e acompanhar)
	Language    string   `json:"language,omitempty"` // Go, Rust, Python, Java, C, ...
	License     string   `json:"license,omitempty"`
	Install     string   `json:"install,omitempty"` // como instalar no host
	Invoke      string   `json:"invoke,omitempty"`  // como o agente usa (exemplo de linha de comando)
	Scope       string   `json:"scope,omitempty"`   // worker|planner|both
	Safety      string   `json:"safety,omitempty"`  // recon|ativo|ofensivo-lab
	Tags        []string `json:"tags,omitempty"`
	Builtin     bool     `json:"builtin"`          // veio do catálogo embutido (gerenciado) × acoplado pelo operador
	CatVer      int      `json:"catver,omitempty"` // versão do catálogo que preencheu os campos (só builtins)
	Enabled     bool     `json:"enabled"`
	Created     string   `json:"created"`
	Updated     string   `json:"updated,omitempty"`
}

type PluginStore struct {
	mu    sync.Mutex
	path  string
	items []*Plugin
}

func OpenPlugins(path string) (*PluginStore, error) {
	ps := &PluginStore{path: path}
	if err := loadJSONL(path, func(b []byte) {
		var p Plugin
		if json.Unmarshal(b, &p) == nil && p.ID != "" {
			cp := p
			ps.items = append(ps.items, &cp)
		}
	}); err != nil {
		return nil, err
	}
	return ps, nil
}

func (ps *PluginStore) save() {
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

func (ps *PluginStore) sorted() []*Plugin {
	out := make([]*Plugin, len(ps.items))
	copy(out, ps.items)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return catOrder(out[i].Category) < catOrder(out[j].Category)
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

func (ps *PluginStore) List() []Plugin {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	src := ps.sorted()
	out := make([]Plugin, 0, len(src))
	for _, p := range src {
		out = append(out, *p)
	}
	return out
}

func (ps *PluginStore) Get(id string) (Plugin, bool) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for _, p := range ps.items {
		if p.ID == id {
			return *p, true
		}
	}
	return Plugin{}, false
}

func (ps *PluginStore) Count() int {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return len(ps.items)
}

func (ps *PluginStore) CountEnabled() int {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	n := 0
	for _, p := range ps.items {
		if p.Enabled {
			n++
		}
	}
	return n
}

func normPluginCategory(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "outros"
	}
	return s
}

func (ps *PluginStore) nameTaken(name, exceptID string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	for _, p := range ps.items {
		if p.ID != exceptID && strings.ToLower(p.Name) == n {
			return true
		}
	}
	return false
}

// Add grava um plugin ACOPLADO pelo operador (custom, não-builtin).
func (ps *PluginStore) Add(p Plugin) Plugin {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	p.ID = genShortID()
	p.Builtin = false
	p.CatVer = 0
	p.Category = normPluginCategory(p.Category)
	p.Scope = normScope(p.Scope)
	p.Created = time.Now().Format(time.RFC3339)
	p.Updated = p.Created
	if ps.nameTaken(p.Name, p.ID) {
		p.Name = p.Name + "-" + p.ID[:4]
	}
	cp := p
	ps.items = append(ps.items, &cp)
	ps.save()
	return cp
}

func (ps *PluginStore) Update(id string, p Plugin) (Plugin, bool) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for _, q := range ps.items {
		if q.ID != id {
			continue
		}
		q.Name = p.Name
		q.Category = normPluginCategory(p.Category)
		q.Domain = p.Domain
		q.Description = p.Description
		q.Repo = p.Repo
		q.Language = p.Language
		q.License = p.License
		q.Install = p.Install
		q.Invoke = p.Invoke
		q.Scope = normScope(p.Scope)
		q.Safety = p.Safety
		q.Tags = p.Tags
		q.Updated = time.Now().Format(time.RFC3339)
		ps.save()
		return *q, true
	}
	return Plugin{}, false
}

func (ps *PluginStore) SetEnabled(id string, enabled bool) bool {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for _, q := range ps.items {
		if q.ID == id {
			q.Enabled = enabled
			q.Updated = time.Now().Format(time.RFC3339)
			ps.save()
			return true
		}
	}
	return false
}

// Delete remove um plugin. Builtins do catálogo não podem ser excluídos (voltariam
// na próxima inicialização); desabilite-os em vez disso. Devolve (removido, era_builtin).
func (ps *PluginStore) Delete(id string) (bool, bool) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for i, q := range ps.items {
		if q.ID != id {
			continue
		}
		if q.Builtin {
			return false, true
		}
		ps.items = append(ps.items[:i], ps.items[i+1:]...)
		ps.save()
		return true, false
	}
	return false, false
}

// Guidance monta a seção "ARSENAL EXTERNO" do prompt, só com os plugins HABILITADOS
// cujo escopo bate com o papel (worker/planner/both). O worker recebe o exemplo de
// invocação; o planejador recebe só nome e propósito, para planejar em cima do que
// está disponível. O repositório (Repo) fica de fora do prompt — é para a UI humana.
func (ps *PluginStore) Guidance(role string) string {
	role = normScope(role)
	ps.mu.Lock()
	defer ps.mu.Unlock()
	var picked []*Plugin
	for _, p := range ps.sorted() {
		if !p.Enabled {
			continue
		}
		sc := p.Scope
		if sc == "" {
			sc = SkillBoth
		}
		if sc == SkillBoth || sc == role {
			picked = append(picked, p)
		}
	}
	if len(picked) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("== ARSENAL EXTERNO (PLUGINS HABILITADOS) ==\n")
	b.WriteString("Ferramentas de terceiros instaladas no host, que você roda via `bash` — SEMPRE dentro do ESCOPO e pelo proxy do cangaceiro. Se uma não estiver instalada, o comando falha: siga para outra abordagem ou peça a instalação ao operador. Achado só vira finding depois do teste decisivo no alvo.\n")
	lastCat := ""
	for _, p := range picked {
		if p.Category != lastCat {
			b.WriteString("\n[" + categoryLabel(p.Category) + "]\n")
			lastCat = p.Category
		}
		b.WriteString("• " + p.Name + " — " + p.Description)
		if role == SkillWorker && strings.TrimSpace(p.Invoke) != "" {
			b.WriteString("\n  uso: " + strings.TrimSpace(p.Invoke))
		}
		if p.Safety == "ofensivo-lab" {
			b.WriteString("\n  ⚠ pós-exploração/ofensiva: só em laboratório selado ou com autorização explícita.")
		}
		b.WriteString("\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

var catOrderList = []string{
	"recon", "ad", "secrets", "cloud", "sca", "deserial", "api",
	"pivot", "c2", "crack", "exploit", "knowledge", "intel", "mobile", "outros",
}

func catOrder(c string) int {
	for i, x := range catOrderList {
		if x == c {
			return i
		}
	}
	return len(catOrderList)
}

func categoryLabel(c string) string {
	switch c {
	case "recon":
		return "Recon / superfície"
	case "ad":
		return "Active Directory"
	case "secrets":
		return "Segredos"
	case "cloud":
		return "Nuvem"
	case "sca":
		return "SCA / dependências / containers"
	case "deserial":
		return "Desserialização"
	case "api":
		return "API / parâmetros"
	case "pivot":
		return "Pivot / túnel"
	case "c2":
		return "C2 / pós-exploração"
	case "crack":
		return "Quebra de senha"
	case "exploit":
		return "Exploração"
	case "knowledge":
		return "Conhecimento (ingestão)"
	case "intel":
		return "Inteligência (fontes)"
	case "mobile":
		return "Mobile"
	default:
		return "Outros"
	}
}
