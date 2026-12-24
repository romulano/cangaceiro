package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"cangaceiro/agent"
	"cangaceiro/integ"
	"cangaceiro/intel"
	"cangaceiro/llm"
	"cangaceiro/ponte"
	"cangaceiro/rag"
	"cangaceiro/report"
	"cangaceiro/store"
)

type RunTaskFunc func(ctx context.Context, t *store.Task, profile *store.LLMProfile) error

type Server struct {
	Store        *store.Store
	Hub          *Hub
	RunTask      RunTaskFunc
	Client       *llm.Client
	Scope        func() string
	AddScope     func(string) (string, error)
	Token        string
	Intel        *intel.Store
	Notes        *agent.NoteBox
	Tasks        *store.TaskStore
	Profiles     *store.ProfileStore
	Proxies      *store.ProxyStore
	Vpns         *store.VpnStore
	Skills       *store.SkillStore
	Knowledge    *store.KnowledgeStore
	Experience   *store.ExperienceStore
	Gaiola       *rag.Gaiola
	Integrations *integ.Hub
	Ponte        *ponte.API
	Settings     *store.SettingsStore
	ProgsDir     string
	Mod          *Modifier
	RewriteGoal  func(ctx context.Context, goal string, profile *store.LLMProfile) (string, error)

	mu           sync.Mutex
	running      bool
	curTask      string
	pauseID      string
	lastTaskID   string
	lastLog      string
	cancel       context.CancelFunc
	intelBusy    bool
	analysisBusy bool
	taskWake     chan struct{}
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/findings", s.handleFindings)
	mux.HandleFunc("/api/facts", s.handleFacts)
	mux.HandleFunc("/api/assets", s.handleAssets)
	mux.HandleFunc("/api/graph", s.handleGraph)
	mux.HandleFunc("/api/traffic", s.handleTraffic)
	mux.HandleFunc("/api/mission", s.handleMission)
	mux.HandleFunc("/api/mission/cancel", s.handleCancel)
	mux.HandleFunc("/api/mission/note", s.handleMissionNote)
	mux.HandleFunc("/api/scope/add", s.handleScopeAdd)
	mux.HandleFunc("/api/events", s.handleEvents)
	mux.HandleFunc("/api/events/history", s.handleEventsHistory)
	mux.HandleFunc("/api/report", s.handleReport)
	mux.HandleFunc("/api/tasks", s.handleTasks)
	mux.HandleFunc("/api/tasks/cancel", s.handleTaskCancel)
	mux.HandleFunc("/api/tasks/pause", s.handleTaskPause)
	mux.HandleFunc("/api/tasks/resume", s.handleTaskResume)
	mux.HandleFunc("/api/tasks/update", s.handleTaskUpdate)
	mux.HandleFunc("/api/tasks/confirm", s.handleTaskConfirm)
	mux.HandleFunc("/api/tasks/repropose", s.handleTaskRepropose)
	mux.HandleFunc("/api/tasks/amend", s.handleTaskAmend)
	mux.HandleFunc("/api/tasks/start", s.handleTaskStart)
	mux.HandleFunc("/api/tasks/archive", s.handleTaskArchive)
	mux.HandleFunc("/api/tasks/delete", s.handleTaskDelete)
	mux.HandleFunc("/api/llm/profiles", s.handleProfiles)
	mux.HandleFunc("/api/llm/profiles/update", s.handleProfileUpdate)
	mux.HandleFunc("/api/llm/profiles/activate", s.handleProfileActivate)
	mux.HandleFunc("/api/llm/profiles/delete", s.handleProfileDelete)
	mux.HandleFunc("/api/llm/profiles/test", s.handleProfileTest)
	mux.HandleFunc("/api/settings", s.handleSettings)
	mux.HandleFunc("/api/proxies", s.handleProxies)
	mux.HandleFunc("/api/proxies/update", s.handleProxyUpdate)
	mux.HandleFunc("/api/proxies/activate", s.handleProxyActivate)
	mux.HandleFunc("/api/proxies/delete", s.handleProxyDelete)
	mux.HandleFunc("/api/proxies/test", s.handleProxyTest)
	mux.HandleFunc("/api/vpns", s.handleVPNs)
	mux.HandleFunc("/api/vpns/update", s.handleVPNUpdate)
	mux.HandleFunc("/api/vpns/activate", s.handleVPNActivate)
	mux.HandleFunc("/api/vpns/delete", s.handleVPNDelete)
	mux.HandleFunc("/api/vpns/test", s.handleVPNTest)
	mux.HandleFunc("/api/skills", s.handleSkills)
	mux.HandleFunc("/api/skills/update", s.handleSkillUpdate)
	mux.HandleFunc("/api/skills/toggle", s.handleSkillToggle)
	mux.HandleFunc("/api/skills/delete", s.handleSkillDelete)
	mux.HandleFunc("/api/skills/import", s.handleSkillImport)
	mux.HandleFunc("/api/skills/export", s.handleSkillExport)
	mux.HandleFunc("/api/gaiola", s.handleGaiola)
	mux.HandleFunc("/api/knowledge", s.handleKnowledge)
	mux.HandleFunc("/api/knowledge/update", s.handleKnowledgeUpdate)
	mux.HandleFunc("/api/knowledge/toggle", s.handleKnowledgeToggle)
	mux.HandleFunc("/api/knowledge/delete", s.handleKnowledgeDelete)
	mux.HandleFunc("/api/knowledge/purge", s.handleKnowledgePurge)
	mux.HandleFunc("/api/knowledge/refresh", s.handleKnowledgeRefresh)
	mux.HandleFunc("/api/experience", s.handleExperience)
	mux.HandleFunc("/api/experience/update", s.handleExperienceUpdate)
	mux.HandleFunc("/api/experience/toggle", s.handleExperienceToggle)
	mux.HandleFunc("/api/experience/delete", s.handleExperienceDelete)
	mux.HandleFunc("/api/experience/purge", s.handleExperiencePurge)
	mux.HandleFunc("/api/programs", s.handlePrograms)
	mux.HandleFunc("/api/integrations", s.handleIntegrations)
	mux.HandleFunc("/api/integrations/connect", s.handleIntegrationConnect)
	mux.HandleFunc("/api/integrations/test", s.handleIntegrationTest)
	mux.HandleFunc("/api/integrations/toggle", s.handleIntegrationToggle)
	mux.HandleFunc("/api/integrations/delete", s.handleIntegrationDelete)
	mux.HandleFunc("/api/integrations/items", s.handleIntegrationItems)
	mux.HandleFunc("/api/integrations/item", s.handleIntegrationItem)
	mux.HandleFunc("/api/integrations/contract", s.handleIntegrationContract)
	mux.HandleFunc("/api/ponte", s.handlePonte)
	mux.HandleFunc("/api/ponte/revogar", s.handlePonteRevogar)
	mux.HandleFunc("/api/ponte/missoes", s.handlePonteMissoes)
	mux.HandleFunc("/api/ponte/previa", s.handlePontePrevia)
	mux.HandleFunc("/api/intel/sources", s.handleIntelSources)
	mux.HandleFunc("/api/intel/sources/delete", s.handleIntelDelete)
	mux.HandleFunc("/api/intel/sources/toggle", s.handleIntelToggle)
	mux.HandleFunc("/api/intel/refresh", s.handleIntelRefresh)
	mux.HandleFunc("/api/intel/items", s.handleIntelItems)
	mux.HandleFunc("/api/modificador/state", s.handleModState)
	mux.HandleFunc("/api/modificador/chat", s.handleModChat)
	mux.HandleFunc("/api/modificador/cancel", s.handleModCancel)
	mux.HandleFunc("/api/modificador/reset", s.handleModReset)
	mux.HandleFunc("/api/modificador/build", s.handleModBuild)
	mux.HandleFunc("/api/modificador/restart", s.handleModRestart)
	s.registerUI(mux)
	if s.taskWake == nil {
		s.taskWake = make(chan struct{}, 1)
	}
	return s.auth(mux)
}

// setSecurityHeaders aplica cabeçalhos de segurança a TODA resposta do painel:
// limita o enquadramento à MESMA origem (clickjacking), sniff de tipo, e uma CSP
// que prende o que a página pode carregar e PARA ONDE ela pode falar
// (connect-src 'self') — isto limita a exfiltração mesmo que um valor malicioso
// do alvo escape para o DOM. O script embutido ainda exige 'unsafe-inline'; o
// escape na renderização (ver Cadeia/openFinding) é a defesa direta contra a
// injeção. O enquadramento é SAMEORIGIN (não DENY) porque a aba Laudo embute o
// próprio /api/report num <iframe>: como painel e laudo são a MESMA origem
// (mesma porta), 'self' libera isso e continua barrando qualquer OUTRA origem
// (um laboratório em outra porta = origem diferente).
func setSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "SAMEORIGIN")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy",
		"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "+
			"img-src 'self' data:; font-src 'self' data:; connect-src 'self'; "+
			"frame-ancestors 'self'; base-uri 'none'; form-action 'self'; object-src 'none'")
	h.Add("Vary", "Origin")
}

// sameOriginRequest barra o ataque de 4.3: uma página servida por OUTRA origem
// (um laboratório em 127.0.0.1:OUTRA_PORTA aberto no mesmo navegador) não pode
// comandar o painel, mesmo que o navegador anexe o cookie de sessão — SameSite
// não distingue porta. Pede que a Origin, quando houver, bata com o host do
// painel; sem Origin, recusa Sec-Fetch-Site cross/same-site. Clientes
// não-navegador (curl, MCP) não mandam nenhum dos dois e passam (usam Bearer).
func sameOriginRequest(r *http.Request) bool {
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Host == "" {
			return false
		}
		return strings.EqualFold(u.Host, r.Host)
	}
	switch r.Header.Get("Sec-Fetch-Site") {
	case "cross-site", "same-site":
		return false
	}
	return true
}

func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		if strings.HasPrefix(r.URL.Path, "/api/") && !sameOriginRequest(r) {
			http.Error(w, "origem cruzada bloqueada", http.StatusForbidden)
			return
		}
		if s.Token == "" {
			next.ServeHTTP(w, r)
			return
		}
		if c, err := r.Cookie("cangaceiro_token"); err == nil && c.Value == s.Token {
			next.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("Authorization") == "Bearer "+s.Token {
			next.ServeHTTP(w, r)
			return
		}
		if r.URL.Query().Get("token") == s.Token {
			http.SetCookie(w, &http.Cookie{Name: "cangaceiro_token", Value: s.Token, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode})
			if r.Method == http.MethodGet {
				u := *r.URL
				q := u.Query()
				q.Del("token")
				u.RawQuery = q.Encode()
				http.Redirect(w, r, u.String(), http.StatusFound)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if r.Method == http.MethodGet && !strings.HasPrefix(r.URL.Path, "/api/") &&
			strings.Contains(r.Header.Get("Accept"), "text/html") {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Write([]byte(tokenPromptHTML))
			return
		}
		http.Error(w, "não autorizado — informe o token (Bearer, cookie, ou /?token=)", http.StatusUnauthorized)
	})
}

const tokenPromptHTML = `<!doctype html><html lang="pt-BR"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cangaceiro — token de acesso</title>
<style>
 :root{color-scheme:dark}
 *{box-sizing:border-box}
 body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
   background:#0b0e13;color:#e6e8ec;font:16px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;padding:24px}
 .card{width:100%;max-width:360px;background:#141922;border:1px solid #232a36;border-radius:16px;
   padding:28px 24px;box-shadow:0 24px 70px rgba(0,0,0,.5)}
 h1{margin:0 0 4px;font-size:18px}
 p{margin:0 0 18px;color:#9aa4b2;font-size:13px}
 label{display:block;font-size:12px;color:#9aa4b2;margin-bottom:6px}
 input{width:100%;padding:12px 14px;font-size:16px;border-radius:10px;border:1px solid #2b3442;
   background:#0e131b;color:#e6e8ec;outline:none}
 input:focus{border-color:#3b82f6}
 button{width:100%;margin-top:14px;padding:12px 14px;font-size:16px;font-weight:600;border:0;border-radius:10px;
   background:#2563eb;color:#fff;cursor:pointer}
 button:active{background:#1d4ed8}
 .err{color:#f87171;font-size:13px;margin-top:10px;min-height:18px}
</style></head><body>
 <form class="card" id="f">
   <h1>Cangaceiro</h1>
   <p>Informe o token de acesso para abrir o console.</p>
   <label for="t">Token</label>
   <input id="t" name="token" type="password" inputmode="text" autocomplete="current-password"
     autocapitalize="off" autocorrect="off" spellcheck="false" placeholder="token" autofocus>
   <button type="submit">Entrar</button>
   <div class="err" id="e"></div>
 </form>
 <script>
  var f=document.getElementById('f'), t=document.getElementById('t'), e=document.getElementById('e');
  if(new URLSearchParams(location.search).get('token')){ e.textContent='token inválido'; }
  f.addEventListener('submit', function(ev){
    ev.preventDefault();
    var v=(t.value||'').trim();
    if(!v){ e.textContent='digite o token'; return; }
    location.href='/?token='+encodeURIComponent(v)+location.hash;
  });
 </script>
</body></html>`

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	running, last, curTask := s.running, s.lastLog, s.curTask
	s.mu.Unlock()
	scope := ""
	if s.Scope != nil {
		scope = s.Scope()
	}
	task, taskName := "", ""
	if s.Tasks != nil && curTask != "" {
		if t, ok := s.Tasks.Get(curTask); ok {
			task = t.Goal
			taskName = t.Name
		}
	}
	pending := 0
	if s.Tasks != nil {
		pending, _ = s.Tasks.Counts()
	}
	profile := ""
	if s.Profiles != nil {
		if p, ok := s.Profiles.Active(); ok {
			profile = p.Name
		}
	}
	proxyActive, vpnActive := "", ""
	if s.Proxies != nil {
		if p, ok := s.Proxies.Active(); ok {
			proxyActive = p.Name
		}
	}
	if s.Vpns != nil {
		if v, ok := s.Vpns.Active(); ok {
			vpnActive = v.Name
		}
	}
	ct := taskParam(r)
	writeJSON(w, 200, map[string]any{
		"running":       running,
		"last":          last,
		"scope":         scope,
		"findings":      len(s.Store.FindingsFor(ct)),
		"facts":         len(s.Store.FactsFor(ct)),
		"assets":        len(s.Store.AssetsFor(ct)),
		"task":          task,
		"task_id":       curTask,
		"task_name":     taskName,
		"tasks_pending": pending,
		"profile":       profile,
		"proxy_active":  proxyActive,
		"vpn_active":    vpnActive,
	})
}

func taskParam(r *http.Request) string { return strings.TrimSpace(r.URL.Query().Get("task")) }

func (s *Server) handleFindings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.Store.FindingsFor(taskParam(r)))
}

// handleGraph devolve o grafo tipado da proveniência (4.8): objetivo → hipóteses
// → fatos/achados/capacidades, com arestas REAIS derivadas das origens de cada
// hipótese e do id de hipótese gravado em cada item. has_provenance=false em
// missões antigas, sem o rastro.
func (s *Server) handleGraph(w http.ResponseWriter, r *http.Request) {
	task := taskParam(r)
	goal := ""
	if s.Tasks != nil && task != "" {
		if t, ok := s.Tasks.Get(task); ok {
			goal = t.Goal
		}
	}
	writeJSON(w, 200, s.Store.BuildGraph(task, goal))
}

func (s *Server) handleFacts(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.Store.FactsFor(taskParam(r)))
}

func (s *Server) handleAssets(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.Store.AssetsFor(taskParam(r)))
}

func (s *Server) handleTraffic(w http.ResponseWriter, r *http.Request) {
	task := taskParam(r)
	if idStr := r.URL.Query().Get("id"); idStr != "" {
		id, _ := strconv.ParseInt(idStr, 10, 64)
		if t, ok := s.Store.GetTrafficFor(task, id); ok {
			writeJSON(w, 200, t)
			return
		}
		writeJSON(w, 404, map[string]string{"error": "não encontrado"})
		return
	}
	host := r.URL.Query().Get("host")
	contains := r.URL.Query().Get("contains")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit == 0 {
		limit = 50
	}
	writeJSON(w, 200, s.Store.SearchTrafficFor(task, host, contains, limit))
}

type missionReq struct {
	Goal        string   `json:"goal"`
	Scope       []string `json:"scope"`
	SkipRewrite bool     `json:"skip_rewrite"`
}

func (s *Server) handleMission(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req missionReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Goal) == "" {
		writeJSON(w, 400, map[string]string{"error": "informe goal (e opcionalmente scope)"})
		return
	}
	if s.Tasks == nil {
		writeJSON(w, 503, map[string]string{"error": "fila de tarefas indisponível"})
		return
	}
	t := s.Tasks.Add(store.Task{Goal: req.Goal, Scope: req.Scope, Name: firstLine(req.Goal), SkipRewrite: req.SkipRewrite})
	go s.proposeRewrite(t)
	writeJSON(w, 202, map[string]any{"status": "aguardando confirmação", "task": t.ID})
}

func (s *Server) handleCancel(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.cancel != nil {
		s.cancel()
	}
	s.mu.Unlock()
	writeJSON(w, 200, map[string]string{"status": "cancelamento solicitado"})
}

func (s *Server) handleMissionNote(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req struct {
		Text   string `json:"text"`
		TaskID string `json:"task_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Text) == "" {
		writeJSON(w, 400, map[string]string{"error": "informe text"})
		return
	}
	s.mu.Lock()
	running := s.running
	s.mu.Unlock()
	if running {
		if s.Notes == nil {
			writeJSON(w, 503, map[string]string{"error": "canal do operador indisponível"})
			return
		}
		fmt.Fprintf(s.Hub, "\n[operador] %s\n", req.Text)
		s.Notes.Add(req.Text)
		writeJSON(w, 202, map[string]string{"status": "recebido"})
		return
	}
	if s.chatClient() == nil {
		writeJSON(w, 503, map[string]string{"error": "sem missão ativa, e o canal de análise (Client) não está configurado"})
		return
	}
	go s.analyzeNote(req.Text, strings.TrimSpace(req.TaskID))
	writeJSON(w, 202, map[string]string{"status": "analisando"})
}

func (s *Server) knowledgeDigest(taskID string) string {
	if s.Store == nil {
		return "(sem dados coletados ainda)"
	}
	const maxItems = 60
	tail := func(n int, total int) int {
		if total > n {
			return total - n
		}
		return 0
	}
	facts := s.Store.FactsFor(taskID)
	findings := s.Store.FindingsFor(taskID)
	assets := s.Store.AssetsFor(taskID)
	var b strings.Builder
	fmt.Fprintf(&b, "ACHADOS CONFIRMADOS (%d):\n", len(findings))
	for _, f := range findings[tail(maxItems, len(findings)):] {
		fmt.Fprintf(&b, "- #%d [%s] %s — alvo: %s — %s\n", f.ID, f.Severity, f.Title, f.Target, f.Detail)
	}
	fmt.Fprintf(&b, "\nFATOS REGISTRADOS (%d):\n", len(facts))
	for _, f := range facts[tail(maxItems, len(facts)):] {
		fmt.Fprintf(&b, "- %s — alvo: %s — %s\n", f.Summary, f.Target, f.Detail)
	}
	fmt.Fprintf(&b, "\nATIVOS DESCOBERTOS (%d):\n", len(assets))
	for _, a := range assets[tail(maxItems, len(assets)):] {
		fmt.Fprintf(&b, "- [%s] %s\n", a.Type, a.Value)
	}
	return b.String()
}

func (s *Server) analyzeNote(text, taskID string) {
	s.mu.Lock()
	if s.analysisBusy {
		s.mu.Unlock()
		fmt.Fprintf(s.Hub, "\033[33m%s\033[0m ainda estou respondendo a pergunta anterior — manda de novo em um instante.\n", cangaceiroTag(taskID))
		return
	}
	s.analysisBusy = true
	fallback := s.lastTaskID
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.analysisBusy = false; s.mu.Unlock() }()
	if taskID == "" {
		taskID = fallback
	} else if s.Tasks != nil {
		if _, ok := s.Tasks.Get(taskID); !ok {
			taskID = fallback
		}
	}

	var taskDesc string
	if taskID != "" && s.Tasks != nil {
		if t, ok := s.Tasks.Get(taskID); ok {
			taskDesc = fmt.Sprintf("Tarefa %q (id %s, status %s). Objetivo original: %s", t.Name, t.ID, t.Status, t.Goal)
		}
	}
	if taskDesc == "" {
		taskDesc = "(nenhuma tarefa anterior identificada)"
	}
	sys := "Você é o analista do cangaceiro, um sistema de pentest autorizado. Não há missão ativa agora " +
		"(sem ferramentas, sem rede, sem escopo neste momento) — responda SÓ com o que já foi coletado " +
		"abaixo. Se o operador pedir algo que exige testar/executar algo novo, diga isso claramente e " +
		"sugira reabrir/re-executar a tarefa em vez de inventar um resultado. Seja direto e objetivo, em português."
	usr := fmt.Sprintf("ÚLTIMA TAREFA:\n%s\n\n%s\n\nMENSAGEM DO OPERADOR:\n%s",
		taskDesc, s.knowledgeDigest(taskID), text)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	msg, _, err := s.chatClient().Chat(ctx, []llm.Message{
		{Role: "system", Content: sys},
		{Role: "user", Content: usr},
	}, nil)
	tag := cangaceiroTag(taskID)
	if err != nil {
		fmt.Fprintf(s.Hub, "\033[31m%s\033[0m erro ao analisar: %v\n", tag, err)
		return
	}
	answer := strings.TrimSpace(msg.Content)
	if answer == "" {
		answer = "(sem resposta do modelo)"
	}
	fmt.Fprintf(s.Hub, "\033[35m%s\033[0m %s\n", tag, answer)
}

func cangaceiroTag(taskID string) string {
	if strings.TrimSpace(taskID) == "" {
		return "[cangaceiro]"
	}
	return "[cangaceiro:" + taskID + "]"
}

func (s *Server) handleScopeAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req struct {
		Entry string `json:"entry"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Entry) == "" {
		writeJSON(w, 400, map[string]string{"error": "informe entry (IP, host, domínio ou CIDR)"})
		return
	}
	if s.AddScope == nil {
		writeJSON(w, 503, map[string]string{"error": "expansão de escopo indisponível"})
		return
	}
	added, err := s.AddScope(req.Entry)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	scopeNow := ""
	if s.Scope != nil {
		scopeNow = s.Scope()
	}
	writeJSON(w, 200, map[string]string{"status": "adicionado", "entry": added, "scope": scopeNow})
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	scope := ""
	if s.Scope != nil {
		scope = s.Scope()
	}
	task := taskParam(r)
	meta := report.Meta{Title: "Laudo de Teste de Penetração", Tool: "Cangaceiro", Scope: scope}
	if task != "" && s.Tasks != nil {
		if t, ok := s.Tasks.Get(task); ok {
			meta.Subtitle = t.Name
			if len(t.Scope) > 0 {
				meta.Scope = strings.Join(t.Scope, ", ")
			}
			if len(t.OutScope) > 0 {
				meta.OutScope = strings.Join(t.OutScope, ", ")
			}
			meta.Period, meta.Duration = report.Period(t.Started, t.Finished)
		}
	}
	findings := s.Store.FindingsFor(task)
	facts := s.Store.FactsFor(task)
	assets := s.Store.AssetsFor(task)
	if r.URL.Query().Get("format") == "md" {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Write([]byte(report.Markdown(findings, facts, assets, meta)))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(report.HTML(findings, facts, assets, meta)))
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming não suportado", 500)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch, recent := s.Hub.Subscribe()
	defer s.Hub.Unsubscribe(ch)

	lastID := int64(-1)
	if v := strings.TrimSpace(r.Header.Get("Last-Event-ID")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			lastID = n
		}
	}
	for _, m := range recent {
		if m.Seq <= lastID {
			continue
		}
		fmt.Fprintf(w, "id: %d\ndata: %s\n\n", m.Seq, m.Line)
	}
	flusher.Flush()

	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case m, ok := <-ch:
			if !ok {
				return
			}
			fmt.Fprintf(w, "id: %d\ndata: %s\n\n", m.Seq, m.Line)
			flusher.Flush()
		case <-ping.C:
			fmt.Fprintf(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

// handleEventsHistory devolve o log completo (última execução) de uma missão,
// para o cliente reconstruir o chat/runs/geral ao abrir ou recarregar a tela —
// o stream ao vivo só reenvia um buraco pequeno de linhas recentes.
func (s *Server) handleEventsHistory(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("task"))
	lines, seq := s.Hub.MissionLog(id)
	if lines == nil {
		lines = []string{}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"lines": lines, "seq": seq})
}

type addSourceReq struct {
	Name string   `json:"name"`
	URL  string   `json:"url"`
	Kind string   `json:"kind"`
	Tags []string `json:"tags"`
}

func (s *Server) handleIntelSources(w http.ResponseWriter, r *http.Request) {
	if s.Intel == nil {
		writeJSON(w, 503, map[string]string{"error": "base de inteligência indisponível"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.mu.Lock()
		busy := s.intelBusy
		s.mu.Unlock()
		ns, ni := s.Intel.Counts()
		writeJSON(w, 200, map[string]any{
			"sources":       s.Intel.Sources(),
			"busy":          busy,
			"total_sources": ns,
			"total_items":   ni,
		})
	case http.MethodPost:
		var req addSourceReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.URL) == "" {
			writeJSON(w, 400, map[string]string{"error": "informe url (e opcionalmente name, kind, tags)"})
			return
		}
		src, err := s.Intel.AddSource(req.Name, req.URL, req.Kind, req.Tags)
		if err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error(), "source": src})
			return
		}
		writeJSON(w, 201, src)
	default:
		writeJSON(w, 405, map[string]string{"error": "use GET ou POST"})
	}
}

type intelIDReq struct {
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
}

func (s *Server) handleIntelDelete(w http.ResponseWriter, r *http.Request) {
	if s.Intel == nil {
		writeJSON(w, 503, map[string]string{"error": "base de inteligência indisponível"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req intelIDReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		writeJSON(w, 400, map[string]string{"error": "informe id"})
		return
	}
	if s.Intel.DeleteSource(req.ID) {
		writeJSON(w, 200, map[string]string{"status": "removida"})
		return
	}
	writeJSON(w, 404, map[string]string{"error": "fonte não encontrada"})
}

func (s *Server) handleIntelToggle(w http.ResponseWriter, r *http.Request) {
	if s.Intel == nil {
		writeJSON(w, 503, map[string]string{"error": "base de inteligência indisponível"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req intelIDReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		writeJSON(w, 400, map[string]string{"error": "informe id e enabled"})
		return
	}
	if s.Intel.SetEnabled(req.ID, req.Enabled) {
		writeJSON(w, 200, map[string]string{"status": "atualizada"})
		return
	}
	writeJSON(w, 404, map[string]string{"error": "fonte não encontrada"})
}

func (s *Server) handleIntelRefresh(w http.ResponseWriter, r *http.Request) {
	if s.Intel == nil {
		writeJSON(w, 503, map[string]string{"error": "base de inteligência indisponível"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	s.mu.Lock()
	if s.intelBusy {
		s.mu.Unlock()
		writeJSON(w, 409, map[string]string{"error": "já há uma atualização em andamento"})
		return
	}
	s.intelBusy = true
	s.mu.Unlock()
	go func() {
		defer func() {
			s.mu.Lock()
			s.intelBusy = false
			s.mu.Unlock()
		}()
		fmt.Fprintf(s.Hub, "\n[intel] atualizando fontes…\n")
		added := intel.RefreshAll(context.Background(), s.Intel, func(src intel.Source, n int, err error) {
			if err != nil {
				fmt.Fprintf(s.Hub, "[intel] %s: erro: %v\n", src.Name, err)
			} else {
				fmt.Fprintf(s.Hub, "[intel] %s: +%d itens\n", src.Name, n)
			}
		})
		fmt.Fprintf(s.Hub, "[intel] atualização concluída: %d itens novos\n", added)
	}()
	writeJSON(w, 202, map[string]string{"status": "atualização iniciada"})
}

func (s *Server) handleIntelItems(w http.ResponseWriter, r *http.Request) {
	if s.Intel == nil {
		writeJSON(w, 503, map[string]string{"error": "base de inteligência indisponível"})
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 100
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	var items []intel.Item
	if q != "" {
		items = s.Intel.Buscar(r.Context(), q, limit)
	} else {
		items = s.Intel.Items(limit)
	}
	if items == nil {
		items = []intel.Item{}
	}
	writeJSON(w, 200, items)
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	return trunc(s, 70)
}

func trunc(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func (s *Server) wake() {
	if s.taskWake == nil {
		return
	}
	select {
	case s.taskWake <- struct{}{}:
	default:
	}
}

func (s *Server) RunQueue(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		t, tctx, ok := s.claimNext()
		if !ok {
			select {
			case <-ctx.Done():
				return
			case <-s.taskWake:
			case <-time.After(3 * time.Second):
			}
			continue
		}
		s.runTask(tctx, t)
	}
}

func (s *Server) claimNext() (store.Task, context.Context, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running || s.Tasks == nil {
		return store.Task{}, nil, false
	}
	t, ok := s.Tasks.NextQueued()
	if !ok {
		return store.Task{}, nil, false
	}
	s.running = true
	s.curTask = t.ID
	tctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	if s.Notes != nil {
		s.Notes.Drain()
	}
	return t, tctx, true
}

func (s *Server) runTask(tctx context.Context, t store.Task) {
	if s.Tasks != nil {
		s.Tasks.MarkRunning(t.ID)
	}
	var prof *store.LLMProfile
	if s.Profiles != nil {
		var p store.LLMProfile
		var ok bool
		if strings.TrimSpace(t.ProfileID) != "" {
			p, ok = s.Profiles.Get(t.ProfileID)
		} else {
			p, ok = s.Profiles.Active()
		}
		if ok {
			prof = &p
		}
	}
	if s.Store != nil {
		s.Store.SetCurrentTask(t.ID)
		defer s.Store.SetCurrentTask("")
	}
	goalOneLine := strings.NewReplacer("\r\n", "⏎", "\n", "⏎", "\r", "⏎").Replace(t.Goal)
	fmt.Fprintf(s.Hub, "\n\033[36m[tarefa] ▶ %s %s\033[0m\n", t.ID, goalOneLine)

	var runErr error
	if s.RunTask != nil {
		runErr = s.RunTask(tctx, &t, prof)
	} else {
		runErr = fmt.Errorf("executor de tarefa indisponível")
	}

	nf := 0
	if s.Store != nil {
		nf = len(s.Store.FindingsFor(t.ID))
	}
	s.mu.Lock()
	wasPause := s.pauseID == t.ID
	s.pauseID = ""
	s.mu.Unlock()

	status, errMsg := store.TaskDone, ""
	if wasPause {
		status, errMsg = store.TaskPaused, "pausada pelo operador"
	} else if tctx.Err() != nil {
		status, errMsg = store.TaskCanceled, "cancelada pelo operador"
	} else if errors.Is(runErr, agent.ErrUsageLimit) {
		status, errMsg = store.TaskPaused, runErr.Error()+" — aumente o limite e retome"
		fmt.Fprintf(s.Hub, "\n[tarefa] pausada: %v\n", runErr)
	} else if runErr != nil {
		status, errMsg = store.TaskFailed, runErr.Error()
		fmt.Fprintf(s.Hub, "\n[tarefa] erro: %v\n", runErr)
	}
	if s.Tasks != nil {
		s.Tasks.Finish(t.ID, status, errMsg, nf)
	}
	fmt.Fprintf(s.Hub, "[tarefa] ■ encerrada (%s)\n", status)

	s.mu.Lock()
	s.running = false
	s.curTask = ""
	s.lastTaskID = t.ID
	s.cancel = nil
	s.lastLog = time.Now().Format(time.RFC3339)
	s.mu.Unlock()
	s.wake()
}

func (s *Server) idBody(w http.ResponseWriter, r *http.Request) string {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return ""
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ID) == "" {
		writeJSON(w, 400, map[string]string{"error": "informe id"})
		return ""
	}
	return req.ID
}

type taskReq struct {
	Name            string             `json:"name"`
	Category        string             `json:"category"`
	Goal            string             `json:"goal"`
	Description     string             `json:"description"`
	Scope           []string           `json:"scope"`
	OutScope        []string           `json:"out_scope"`
	Briefing        []store.Attachment `json:"briefing"`
	PromptLang      string             `json:"prompt_lang"`
	ProfileID       string             `json:"profile_id"`
	UseProxy        bool               `json:"use_proxy"`
	UseVPN          bool               `json:"use_vpn"`
	Rounds          int                `json:"rounds"`
	MaxSteps        int                `json:"max_steps"`
	MaxSeconds      int                `json:"max_seconds"`
	Workers         int                `json:"workers"`
	AutoScopeVhosts bool               `json:"auto_scope_vhosts"`
	SkipRewrite     bool               `json:"skip_rewrite"`
	UsageLimitPct   float64            `json:"usage_limit_pct"`
	UsageCheckEvery int                `json:"usage_check_every"`
	Restrictions    string             `json:"restrictions"`
}

func (r taskReq) usageErr() string {
	if r.UsageLimitPct < 0 || r.UsageLimitPct > 100 {
		return "usage_limit_pct deve ficar entre 0 e 100"
	}
	if r.UsageCheckEvery < 0 {
		return "usage_check_every não pode ser negativo"
	}
	return ""
}

const (
	briefingMaxFiles   = 10
	briefingMaxPerFile = 1 << 20 // 1 MiB por arquivo
	briefingMaxTotal   = 4 << 20 // 4 MiB no total
)

// sanitizeBriefing valida e normaliza os anexos da missão: só .json válido,
// nome reduzido a um basename seguro e único, dentro dos limites de tamanho.
// Devolve a lista limpa ou uma mensagem de erro (string vazia = ok).
func sanitizeBriefing(in []store.Attachment) ([]store.Attachment, string) {
	if len(in) == 0 {
		return nil, ""
	}
	if len(in) > briefingMaxFiles {
		return nil, fmt.Sprintf("no máximo %d arquivos auxiliares por missão", briefingMaxFiles)
	}
	out := make([]store.Attachment, 0, len(in))
	seen := map[string]bool{}
	total := 0
	for i, a := range in {
		name := safeBriefingName(a.Name, i)
		if !strings.HasSuffix(strings.ToLower(name), ".json") {
			return nil, fmt.Sprintf("só arquivos .json são aceitos como material auxiliar (%q)", a.Name)
		}
		content := strings.TrimSpace(a.Content)
		if content == "" {
			continue
		}
		if len(content) > briefingMaxPerFile {
			return nil, fmt.Sprintf("%s excede o limite de 1 MiB por arquivo", name)
		}
		if !json.Valid([]byte(content)) {
			return nil, fmt.Sprintf("%s não é um JSON válido", name)
		}
		for seen[name] {
			name = "_" + name
		}
		seen[name] = true
		total += len(content)
		if total > briefingMaxTotal {
			return nil, "o material auxiliar excede o limite total de 4 MiB"
		}
		out = append(out, store.Attachment{Name: name, Content: content})
	}
	return out, ""
}

func safeBriefingName(raw string, idx int) string {
	name := filepath.Base(strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/")))
	name = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			return r
		case r == '.' || r == '-' || r == '_':
			return r
		default:
			return '_'
		}
	}, name)
	name = strings.TrimLeft(name, ".")
	if name == "" || name == ".json" {
		name = fmt.Sprintf("anexo-%d.json", idx+1)
	}
	return name
}

func cleanList(in []string) []string {
	var out []string
	for _, e := range in {
		if e = strings.TrimSpace(e); e != "" {
			out = append(out, e)
		}
	}
	return out
}

func normLang(s string) string {
	if strings.EqualFold(strings.TrimSpace(s), "zh") {
		return "zh"
	}
	return ""
}

func (s *Server) handleTasks(w http.ResponseWriter, r *http.Request) {
	if s.Tasks == nil {
		writeJSON(w, 503, map[string]string{"error": "fila de tarefas indisponível"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.mu.Lock()
		cur := s.curTask
		s.mu.Unlock()
		pending, total := s.Tasks.Counts()
		writeJSON(w, 200, map[string]any{"tasks": s.Tasks.List(), "current": cur, "pending": pending, "total": total})
	case http.MethodPost:
		var req taskReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Goal) == "" {
			writeJSON(w, 400, map[string]string{"error": "informe goal (objetivo)"})
			return
		}
		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = firstLine(req.Goal)
		}
		sc := cleanList(req.Scope)
		briefing, bmsg := sanitizeBriefing(req.Briefing)
		if bmsg != "" {
			writeJSON(w, 400, map[string]string{"error": bmsg})
			return
		}
		if msg := req.usageErr(); msg != "" {
			writeJSON(w, 400, map[string]string{"error": msg})
			return
		}
		if req.UseProxy && !s.hasActiveProxy() {
			writeJSON(w, 409, map[string]string{"error": "use_proxy exige um proxy ATIVO cadastrado — tarefa recusada para não vazar o IP real"})
			return
		}
		if req.UseVPN && !s.hasActiveVPN() {
			writeJSON(w, 409, map[string]string{"error": "use_vpn exige uma VPN ATIVA cadastrada — tarefa recusada para não vazar o IP real"})
			return
		}
		t := s.Tasks.Add(store.Task{
			Name: name, Category: strings.TrimSpace(req.Category), Goal: req.Goal,
			Description: req.Description, Scope: sc, OutScope: cleanList(req.OutScope), Briefing: briefing,
			PromptLang: normLang(req.PromptLang), ProfileID: req.ProfileID,
			UseProxy: req.UseProxy, UseVPN: req.UseVPN,
			Rounds: req.Rounds, MaxSteps: req.MaxSteps, MaxSeconds: req.MaxSeconds, Workers: req.Workers,
			AutoScopeVhosts: req.AutoScopeVhosts, SkipRewrite: req.SkipRewrite,
			UsageLimitPct: req.UsageLimitPct, UsageCheckEvery: req.UsageCheckEvery,
			Restrictions: strings.TrimSpace(req.Restrictions),
		})
		go s.proposeRewrite(t)
		writeJSON(w, 201, t)
	default:
		writeJSON(w, 405, map[string]string{"error": "use GET ou POST"})
	}
}

func (s *Server) proposeRewrite(t store.Task) {
	if t.SkipRewrite {
		if s.Tasks != nil {
			s.Tasks.SetProposed(t.ID, t.Goal)
		}
		fmt.Fprintf(s.Hub, "\n\033[36m[tarefa] ⟡ %s aguardando confirmação do operador (pré-etapa: reescrita DESLIGADA — prompt verbatim)\033[0m\n", t.ID)
		return
	}
	s.proposeRewriteText(t, t.Goal, t.Goal)
}

func (s *Server) proposeRewriteText(t store.Task, input, fallback string) {
	proposed := strings.TrimSpace(fallback)
	if s.RewriteGoal != nil {
		var prof *store.LLMProfile
		if s.Profiles != nil {
			if strings.TrimSpace(t.ProfileID) != "" {
				if p, ok := s.Profiles.Get(t.ProfileID); ok {
					prof = &p
				}
			} else if p, ok := s.Profiles.Active(); ok {
				prof = &p
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		if out, err := s.RewriteGoal(ctx, input, prof); err != nil {
			fmt.Fprintf(s.Hub, "\n\033[33m[tarefa] ⚠ %s: reescrita do prompt falhou (%v) — usando o texto anterior\033[0m\n", t.ID, err)
		} else if r := strings.TrimSpace(out); r != "" {
			proposed = r
		}
	}
	if s.Tasks != nil {
		s.Tasks.SetProposed(t.ID, proposed)
	}
	fmt.Fprintf(s.Hub, "\n\033[36m[tarefa] ⟡ %s aguardando confirmação do operador (pré-etapa: prompt reescrito)\033[0m\n", t.ID)
}

func (s *Server) handleTaskRepropose(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req struct {
		ID   string `json:"id"`
		Note string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ID) == "" {
		writeJSON(w, 400, map[string]string{"error": "informe id"})
		return
	}
	t, ok := s.taskAwaiting(w, req.ID)
	if !ok {
		return
	}
	input := t.Goal
	if n := strings.TrimSpace(req.Note); n != "" {
		input += "\n\nEsclarecimento do operador (considere ao reescrever): " + n
	}
	s.Tasks.SetProposed(t.ID, "")
	go s.proposeRewriteText(t, input, t.Goal)
	writeJSON(w, 200, map[string]string{"status": "reescrevendo"})
}

func (s *Server) handleTaskAmend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req struct {
		ID          string `json:"id"`
		Instruction string `json:"instruction"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ID) == "" || strings.TrimSpace(req.Instruction) == "" {
		writeJSON(w, 400, map[string]string{"error": "informe id e instruction"})
		return
	}
	t, ok := s.taskAwaiting(w, req.ID)
	if !ok {
		return
	}
	cur := strings.TrimSpace(t.ProposedGoal)
	if cur == "" {
		cur = t.Goal
	}
	input := "PROMPT ATUAL DA MISSÃO:\n" + cur + "\n\nALTERAÇÃO PEDIDA PELO OPERADOR (aplique SOMENTE isto; preserve o resto do prompt):\n" + strings.TrimSpace(req.Instruction)
	s.Tasks.SetProposed(t.ID, "")
	go s.proposeRewriteText(t, input, cur)
	writeJSON(w, 200, map[string]string{"status": "alterando"})
}

func (s *Server) taskAwaiting(w http.ResponseWriter, id string) (store.Task, bool) {
	if s.Tasks == nil {
		writeJSON(w, 503, map[string]string{"error": "fila de tarefas indisponível"})
		return store.Task{}, false
	}
	t, ok := s.Tasks.Get(id)
	if !ok {
		writeJSON(w, 404, map[string]string{"error": "tarefa não encontrada"})
		return store.Task{}, false
	}
	if t.Status != store.TaskAwaiting {
		writeJSON(w, 409, map[string]string{"error": "tarefa não está aguardando confirmação"})
		return store.Task{}, false
	}
	return t, true
}

func (s *Server) handleTaskConfirm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req struct {
		ID   string `json:"id"`
		Goal string `json:"goal"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ID) == "" {
		writeJSON(w, 400, map[string]string{"error": "informe id"})
		return
	}
	if s.Tasks == nil {
		writeJSON(w, 503, map[string]string{"error": "fila de tarefas indisponível"})
		return
	}
	goal, ok := s.Tasks.ConfirmStart(req.ID, req.Goal)
	if !ok {
		writeJSON(w, 409, map[string]string{"error": "tarefa não está aguardando confirmação (ou objetivo vazio)"})
		return
	}
	s.wake()
	writeJSON(w, 200, map[string]any{"status": "tarefa enfileirada", "task": req.ID, "goal": goal})
}

func (s *Server) handleTaskCancel(w http.ResponseWriter, r *http.Request) {
	id := s.idBody(w, r)
	if id == "" {
		return
	}
	s.mu.Lock()
	cur, cancel := s.curTask, s.cancel
	s.mu.Unlock()
	if id == cur && cancel != nil {
		cancel()
		writeJSON(w, 200, map[string]string{"status": "cancelando a tarefa em execução"})
		return
	}
	if _, ok := s.Tasks.Cancel(id); ok {
		writeJSON(w, 200, map[string]string{"status": "cancelada"})
		return
	}
	writeJSON(w, 404, map[string]string{"error": "tarefa não encontrada"})
}

func (s *Server) handleTaskPause(w http.ResponseWriter, r *http.Request) {
	id := s.idBody(w, r)
	if id == "" {
		return
	}
	s.mu.Lock()
	cur, cancel := s.curTask, s.cancel
	isRunning := id == cur && cancel != nil
	if isRunning {
		s.pauseID = id
	}
	s.mu.Unlock()
	if isRunning {
		cancel()
		writeJSON(w, 200, map[string]string{"status": "pausando a tarefa em execução"})
		return
	}
	if wasQueued, found := s.Tasks.Pause(id); found {
		if wasQueued {
			writeJSON(w, 200, map[string]string{"status": "pausada"})
		} else {
			writeJSON(w, 409, map[string]string{"error": "só dá para pausar uma tarefa na fila ou em execução"})
		}
		return
	}
	writeJSON(w, 404, map[string]string{"error": "tarefa não encontrada"})
}

func (s *Server) handleTaskResume(w http.ResponseWriter, r *http.Request) {
	id := s.idBody(w, r)
	if id == "" {
		return
	}
	if s.Tasks.Resume(id) {
		s.wake()
		writeJSON(w, 200, map[string]string{"status": "retomada"})
		return
	}
	writeJSON(w, 409, map[string]string{"error": "a tarefa não está pausada"})
}

func (s *Server) handleTaskUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req struct {
		ID string `json:"id"`
		taskReq
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ID) == "" {
		writeJSON(w, 400, map[string]string{"error": "informe id"})
		return
	}
	s.mu.Lock()
	cur := s.curTask
	s.mu.Unlock()
	if req.ID == cur {
		writeJSON(w, 409, map[string]string{"error": "não dá para editar a tarefa em execução — pause antes"})
		return
	}
	if _, ok := s.Tasks.Get(req.ID); !ok {
		writeJSON(w, 404, map[string]string{"error": "tarefa não encontrada"})
		return
	}
	if msg := req.usageErr(); msg != "" {
		writeJSON(w, 400, map[string]string{"error": msg})
		return
	}
	briefing, bmsg := sanitizeBriefing(req.Briefing)
	if bmsg != "" {
		writeJSON(w, 400, map[string]string{"error": bmsg})
		return
	}
	if req.UseProxy && !s.hasActiveProxy() {
		writeJSON(w, 409, map[string]string{"error": "use_proxy exige um proxy ATIVO cadastrado"})
		return
	}
	if req.UseVPN && !s.hasActiveVPN() {
		writeJSON(w, 409, map[string]string{"error": "use_vpn exige uma VPN ATIVA cadastrada"})
		return
	}
	sc := cleanList(req.Scope)
	name := strings.TrimSpace(req.Name)
	s.Tasks.Update(req.ID, func(t *store.Task) {
		if strings.TrimSpace(req.Goal) != "" {
			t.Goal = req.Goal
			if name == "" {
				name = firstLine(req.Goal)
			}
		}
		if name != "" {
			t.Name = name
		}
		t.Category = strings.TrimSpace(req.Category)
		t.Description = req.Description
		if len(sc) > 0 {
			t.Scope = sc
		}
		t.OutScope = cleanList(req.OutScope)
		t.Briefing = briefing
		t.PromptLang = normLang(req.PromptLang)
		t.ProfileID = req.ProfileID
		t.UseProxy = req.UseProxy
		t.UseVPN = req.UseVPN
		t.Rounds = req.Rounds
		t.MaxSteps = req.MaxSteps
		t.MaxSeconds = req.MaxSeconds
		t.Workers = req.Workers
		t.AutoScopeVhosts = req.AutoScopeVhosts
		t.SkipRewrite = req.SkipRewrite
		t.UsageLimitPct = req.UsageLimitPct
		t.UsageCheckEvery = req.UsageCheckEvery
		t.Restrictions = strings.TrimSpace(req.Restrictions)
	})
	t2, _ := s.Tasks.Get(req.ID)
	writeJSON(w, 200, t2)
}

func (s *Server) handleTaskStart(w http.ResponseWriter, r *http.Request) {
	id := s.idBody(w, r)
	if id == "" {
		return
	}
	if _, ok := s.Tasks.Get(id); !ok {
		writeJSON(w, 404, map[string]string{"error": "tarefa não encontrada"})
		return
	}
	// Re-executar apaga os resultados anteriores da tarefa. Recusar enquanto ela
	// está EM EXECUÇÃO — senão o purge zera os dados da missão viva (4.6).
	s.mu.Lock()
	runningNow, curNow := s.running, s.curTask
	s.mu.Unlock()
	if runningNow && curNow == id {
		writeJSON(w, 409, map[string]string{"error": "a tarefa está em execução; cancele-a antes de re-executá-la (re-executar apaga os resultados dela)"})
		return
	}
	if s.Store != nil {
		if err := s.Store.PurgeTask(id); err != nil {
			writeJSON(w, 500, map[string]string{"error": "falha ao limpar os resultados anteriores da tarefa: " + err.Error()})
			return
		}
	}
	if s.Tasks.Requeue(id) {
		s.wake()
		writeJSON(w, 200, map[string]string{"status": "reenfileirada"})
		return
	}
	writeJSON(w, 404, map[string]string{"error": "tarefa não encontrada"})
}

func (s *Server) handleTaskArchive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req struct {
		ID       string `json:"id"`
		Archived bool   `json:"archived"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		writeJSON(w, 400, map[string]string{"error": "informe id e archived"})
		return
	}
	if s.Tasks.SetArchived(req.ID, req.Archived) {
		writeJSON(w, 200, map[string]string{"status": "ok"})
		return
	}
	writeJSON(w, 404, map[string]string{"error": "tarefa não encontrada"})
}

// handleGaiola: retrato da sincronização com a RAG.
func (s *Server) handleGaiola(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.Gaiola.Estado())
}

func (s *Server) handleTaskDelete(w http.ResponseWriter, r *http.Request) {
	id := s.idBody(w, r)
	if id == "" {
		return
	}
	s.mu.Lock()
	cur := s.curTask
	s.mu.Unlock()
	if id == cur {
		writeJSON(w, 409, map[string]string{"error": "cancele a tarefa antes de excluí-la"})
		return
	}
	if s.Tasks.Delete(id) {
		if s.Gaiola != nil {
			s.Gaiola.Avisar() // apaga a subcoleção da missão
		}
		writeJSON(w, 200, map[string]string{"status": "removida"})
		return
	}
	writeJSON(w, 404, map[string]string{"error": "tarefa não encontrada"})
}

func profilePublic(p store.LLMProfile) map[string]any {
	hint := ""
	if n := len(p.APIKey); n > 4 {
		hint = "…" + p.APIKey[n-4:]
	} else if n > 0 {
		hint = "•••"
	}
	return map[string]any{
		"id": p.ID, "name": p.Name, "format": p.Format, "model": p.Model, "base_url": p.BaseURL,
		"effort": p.Effort, "role": p.Role, "corrector": p.Corrector, "corrector_effort": p.CorrectorEffort,
		"has_key": p.APIKey != "", "key_hint": hint,
		"max_tokens": p.MaxTokens, "rate_per_sec": p.RatePerSec, "rate_per_min": p.RatePerMin,
		"context_k": p.ContextK, "priority": p.Priority, "streaming": p.Streaming, "active": p.Active,
		"created": p.Created, "last_status": p.LastStatus, "last_test": p.LastTest,
	}
}

func (s *Server) handleSkills(w http.ResponseWriter, r *http.Request) {
	if s.Skills == nil {
		writeJSON(w, 503, map[string]string{"error": "skills indisponíveis"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, 200, map[string]any{"skills": s.Skills.List()})
	case http.MethodPost:
		var req store.Skill
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "corpo inválido"})
			return
		}
		if strings.TrimSpace(req.Name) == "" && strings.TrimSpace(req.Body) == "" {
			writeJSON(w, 400, map[string]string{"error": "informe ao menos nome ou corpo (SKILL.md)"})
			return
		}
		writeJSON(w, 201, s.Skills.Add(req))
	default:
		writeJSON(w, 405, map[string]string{"error": "use GET ou POST"})
	}
}

func (s *Server) handleSkillUpdate(w http.ResponseWriter, r *http.Request) {
	if s.Skills == nil {
		writeJSON(w, 503, map[string]string{"error": "skills indisponíveis"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req store.Skill
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ID) == "" {
		writeJSON(w, 400, map[string]string{"error": "informe id"})
		return
	}
	if sk, ok := s.Skills.Update(req.ID, req); ok {
		writeJSON(w, 200, sk)
		return
	}
	writeJSON(w, 404, map[string]string{"error": "skill não encontrada"})
}

func (s *Server) handleSkillToggle(w http.ResponseWriter, r *http.Request) {
	if s.Skills == nil {
		writeJSON(w, 503, map[string]string{"error": "skills indisponíveis"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req struct {
		ID      string `json:"id"`
		Enabled bool   `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ID) == "" {
		writeJSON(w, 400, map[string]string{"error": "informe id"})
		return
	}
	if s.Skills.SetEnabled(req.ID, req.Enabled) {
		writeJSON(w, 200, map[string]any{"status": "ok", "enabled": req.Enabled})
		return
	}
	writeJSON(w, 404, map[string]string{"error": "skill não encontrada"})
}

func (s *Server) handleSkillDelete(w http.ResponseWriter, r *http.Request) {
	id := s.idBody(w, r)
	if id == "" {
		return
	}
	if s.Skills != nil && s.Skills.Delete(id) {
		writeJSON(w, 200, map[string]string{"status": "removida"})
		return
	}
	writeJSON(w, 404, map[string]string{"error": "skill não encontrada"})
}

func (s *Server) handleSkillImport(w http.ResponseWriter, r *http.Request) {
	if s.Skills == nil {
		writeJSON(w, 503, map[string]string{"error": "skills indisponíveis"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req struct {
		Filename string `json:"filename"`
		Content  string `json:"content"`
		Base64   string `json:"base64"`
		Scope    string `json:"scope"`
		Enable   bool   `json:"enable"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "corpo inválido"})
		return
	}
	var rawBytes []byte
	if strings.TrimSpace(req.Base64) != "" {
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.Base64))
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": "base64 inválido"})
			return
		}
		rawBytes = b
	} else {
		rawBytes = []byte(req.Content)
	}
	if len(rawBytes) == 0 {
		writeJSON(w, 400, map[string]string{"error": "arquivo vazio"})
		return
	}
	text := ""
	fn := strings.ToLower(strings.TrimSpace(req.Filename))
	isZip := strings.HasSuffix(fn, ".zip") || (len(rawBytes) > 4 && rawBytes[0] == 'P' && rawBytes[1] == 'K')
	if isZip {
		md, err := skillMDFromZip(rawBytes)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": "zip sem SKILL.md: " + err.Error()})
			return
		}
		text = md
	} else {
		text = string(rawBytes)
	}
	sk := store.ParseSkillDoc(text)
	if strings.TrimSpace(sk.Scope) == "" {
		sk.Scope = req.Scope
	}
	if strings.TrimSpace(sk.Name) == "" && fn != "" {
		base := fn
		if i := strings.LastIndex(base, "/"); i >= 0 {
			base = base[i+1:]
		}
		base = strings.TrimSuffix(strings.TrimSuffix(base, ".md"), ".zip")
		sk.Name = base
	}
	if strings.TrimSpace(sk.Name) == "" && strings.TrimSpace(sk.Body) == "" {
		writeJSON(w, 400, map[string]string{"error": "não consegui extrair nome nem corpo do arquivo"})
		return
	}
	sk.Enabled = req.Enable
	added := s.Skills.Add(sk)
	if req.Enable {
		s.Skills.SetEnabled(added.ID, true)
		added.Enabled = true
	}
	writeJSON(w, 201, added)
}

func (s *Server) handleSkillExport(w http.ResponseWriter, r *http.Request) {
	if s.Skills == nil {
		writeJSON(w, 503, map[string]string{"error": "skills indisponíveis"})
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeJSON(w, 400, map[string]string{"error": "informe id"})
		return
	}
	sk, ok := s.Skills.Get(id)
	if !ok {
		writeJSON(w, 404, map[string]string{"error": "skill não encontrada"})
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", sk.Name+".md"))
	w.WriteHeader(200)
	_, _ = w.Write([]byte(sk.ExportDoc()))
}

func skillMDFromZip(b []byte) (string, error) {
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return "", err
	}
	var firstMD *zip.File
	for _, f := range zr.File {
		name := strings.ToLower(f.Name)
		if strings.HasSuffix(name, "skill.md") {
			return readZipFile(f)
		}
		if firstMD == nil && strings.HasSuffix(name, ".md") {
			firstMD = f
		}
	}
	if firstMD != nil {
		return readZipFile(firstMD)
	}
	return "", fmt.Errorf("nenhum .md no arquivo")
}

func readZipFile(f *zip.File) (string, error) {
	rc, err := f.Open()
	if err != nil {
		return "", err
	}
	defer rc.Close()
	const max = 1 << 20
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	for len(buf) < max {
		n, err := rc.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			break
		}
	}
	return string(buf), nil
}

func (s *Server) handleProfiles(w http.ResponseWriter, r *http.Request) {
	if s.Profiles == nil {
		writeJSON(w, 503, map[string]string{"error": "perfis de LLM indisponíveis"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		list := s.Profiles.List()
		out := make([]map[string]any, 0, len(list))
		for _, p := range list {
			out = append(out, profilePublic(p))
		}
		writeJSON(w, 200, map[string]any{"profiles": out})
	case http.MethodPost:
		var req store.LLMProfile
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Model) == "" || strings.TrimSpace(req.BaseURL) == "" {
			writeJSON(w, 400, map[string]string{"error": "informe ao menos model e base_url"})
			return
		}
		if strings.TrimSpace(req.Name) == "" {
			req.Name = req.Model
		}
		writeJSON(w, 201, profilePublic(s.Profiles.Add(req)))
	default:
		writeJSON(w, 405, map[string]string{"error": "use GET ou POST"})
	}
}

func (s *Server) handleProfileUpdate(w http.ResponseWriter, r *http.Request) {
	if s.Profiles == nil {
		writeJSON(w, 503, map[string]string{"error": "perfis de LLM indisponíveis"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req store.LLMProfile
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ID) == "" {
		writeJSON(w, 400, map[string]string{"error": "informe id"})
		return
	}
	if p, ok := s.Profiles.Update(req.ID, req); ok {
		writeJSON(w, 200, profilePublic(p))
		return
	}
	writeJSON(w, 404, map[string]string{"error": "perfil não encontrado"})
}

func (s *Server) handleProfileActivate(w http.ResponseWriter, r *http.Request) {
	id := s.idBody(w, r)
	if id == "" {
		return
	}
	if s.Profiles != nil && s.Profiles.SetActive(id) {
		writeJSON(w, 200, map[string]string{"status": "ativado"})
		return
	}
	writeJSON(w, 404, map[string]string{"error": "perfil não encontrado"})
}

func (s *Server) handleProfileDelete(w http.ResponseWriter, r *http.Request) {
	id := s.idBody(w, r)
	if id == "" {
		return
	}
	if s.Profiles != nil && s.Profiles.Delete(id) {
		writeJSON(w, 200, map[string]string{"status": "removido"})
		return
	}
	writeJSON(w, 404, map[string]string{"error": "perfil não encontrado"})
}

func (s *Server) handleProfileTest(w http.ResponseWriter, r *http.Request) {
	id := s.idBody(w, r)
	if id == "" {
		return
	}
	if s.Profiles == nil {
		writeJSON(w, 503, map[string]string{"error": "perfis de LLM indisponíveis"})
		return
	}
	p, ok := s.Profiles.Get(id)
	if !ok {
		writeJSON(w, 404, map[string]string{"error": "perfil não encontrado"})
		return
	}
	cl := llm.New(p.BaseURL, p.APIKey, p.Model)
	cl.MaxTokens = 1024
	cl.Timeout = 25 * time.Second
	cl.Retries = -1
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := time.Now()
	msg, _, err := cl.Chat(ctx, []llm.Message{{Role: "user", Content: "Responda apenas com a palavra: pong"}}, nil)
	ms := time.Since(start).Milliseconds()
	if err != nil {
		s.Profiles.SetTest(id, trunc("erro: "+err.Error(), 180))
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error(), "ms": ms})
		return
	}
	s.Profiles.SetTest(id, fmt.Sprintf("ok · %s · %dms", p.Model, ms))
	writeJSON(w, 200, map[string]any{"ok": true, "ms": ms, "reply": trunc(strings.TrimSpace(msg.Content), 200), "model": p.Model})
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	if s.Settings == nil {
		writeJSON(w, 503, map[string]string{"error": "configurações indisponíveis"})
		return
	}
	profiles := 0
	if s.Profiles != nil {
		profiles = s.Profiles.Count()
	}
	switch r.Method {
	case http.MethodGet:
		cur := s.Settings.Get()
		writeJSON(w, 200, map[string]any{"llm_failover": cur.LLMFailover, "profiles_count": profiles})
	case http.MethodPost:
		var req struct {
			LLMFailover bool `json:"llm_failover"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "corpo inválido"})
			return
		}
		cur := s.Settings.Update(func(st *store.Settings) { st.LLMFailover = req.LLMFailover })
		writeJSON(w, 200, map[string]any{"llm_failover": cur.LLMFailover, "profiles_count": profiles})
	default:
		writeJSON(w, 405, map[string]string{"error": "use GET ou POST"})
	}
}
