package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"cangaceiro/broker"
	"cangaceiro/llm"
	"cangaceiro/store"
)

const (
	modMaxSteps     = 40
	modMaxToolOut   = 14000
	modMaxReadLines = 500
	modMaxFileBytes = 4 << 20
	modGoImage      = "golang:1.23-bookworm"
)

type Modifier struct {
	ProjectDir string
	DataDir    string
	ExePath    string
	Profiles   *store.ProfileStore
	Fallback   *llm.Client
	// Broker: portão de política + auditoria para compilar, trocar o binário e
	// reiniciar. nil = sem portão (comportamento legado).
	Broker *broker.Broker
	// Env: variáveis tiradas do ambiente do processo (segredos) que o binário
	// reiniciado precisa receber de volta.
	Env []string

	mu       sync.Mutex
	loaded   bool
	conv     modConv
	busy     bool
	cancel   context.CancelFunc
	build    modBuild
	building bool
}

type modMsg struct {
	Role    string `json:"role"`
	Content string `json:"content"`
	Tool    string `json:"tool,omitempty"`
	Args    string `json:"args,omitempty"`
	Ok      bool   `json:"ok,omitempty"`
	At      string `json:"at"`
}

type modConv struct {
	ID        string        `json:"id"`
	ProfileID string        `json:"profile_id"`
	Model     string        `json:"model"`
	Msgs      []modMsg      `json:"msgs"`
	History   []llm.Message `json:"history"`
	Backed    []string      `json:"backed,omitempty"`
	Changed   []string      `json:"changed,omitempty"`
	Proposal  string        `json:"proposal,omitempty"`
}

type modBuild struct {
	Status string `json:"status"`
	Log    string `json:"log"`
	At     string `json:"at"`
	Backup string `json:"backup"`
}

func (m *Modifier) convPath() string {
	return filepath.Join(m.DataDir, "modificador", "conversa.json")
}

func newConvID() string { return time.Now().Format("20060102-150405") }

func (m *Modifier) loadLocked() {
	if m.loaded {
		return
	}
	m.loaded = true
	if b, err := os.ReadFile(m.convPath()); err == nil {
		_ = json.Unmarshal(b, &m.conv)
	}
	if m.conv.ID == "" {
		m.conv.ID = newConvID()
	}
}

func (m *Modifier) saveLocked() {
	p := m.convPath()
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	b, err := json.MarshalIndent(m.conv, "", " ")
	if err != nil {
		return
	}
	tmp := p + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, p)
	}
}

func (m *Modifier) addMsg(x modMsg) {
	m.mu.Lock()
	defer m.mu.Unlock()
	x.At = time.Now().Format(time.RFC3339)
	m.conv.Msgs = append(m.conv.Msgs, x)
	m.saveLocked()
}

func (s *Server) modOr503(w http.ResponseWriter) *Modifier {
	if s.Mod == nil {
		writeJSON(w, 503, map[string]string{"error": "modificador indisponível"})
		return nil
	}
	return s.Mod
}

func (s *Server) handleModState(w http.ResponseWriter, r *http.Request) {
	m := s.modOr503(w)
	if m == nil {
		return
	}
	m.mu.Lock()
	m.loadLocked()
	out := map[string]any{
		"busy":        m.busy,
		"conv_id":     m.conv.ID,
		"profile_id":  m.conv.ProfileID,
		"model":       m.conv.Model,
		"msgs":        nonNil(m.conv.Msgs),
		"changed":     nonNil(m.conv.Changed),
		"proposal":    m.conv.Proposal,
		"build":       m.build,
		"building":    m.building,
		"project_dir": m.ProjectDir,
		"exe":         m.ExePath,
		"backups_dir": filepath.Join(m.DataDir, "modificador", "fontes", m.conv.ID),
	}
	m.mu.Unlock()
	out["bin_backups"] = nonNil(m.binBackups(8))
	writeJSON(w, 200, out)
}

func nonNil[T any](xs []T) []T {
	if xs == nil {
		return []T{}
	}
	return xs
}

func (s *Server) handleModChat(w http.ResponseWriter, r *http.Request) {
	m := s.modOr503(w)
	if m == nil {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req struct {
		Text      string `json:"text"`
		ProfileID string `json:"profile_id"`
		Model     string `json:"model"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Text) == "" {
		writeJSON(w, 400, map[string]string{"error": "escreva uma mensagem"})
		return
	}
	client, label, err := m.clientFor(req.ProfileID, req.Model)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	m.mu.Lock()
	m.loadLocked()
	if m.busy {
		m.mu.Unlock()
		writeJSON(w, 409, map[string]string{"error": "o modificador ainda está trabalhando na mensagem anterior"})
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.busy, m.cancel = true, cancel
	m.conv.ProfileID, m.conv.Model = req.ProfileID, strings.TrimSpace(req.Model)
	m.conv.History = append(m.conv.History, llm.Message{Role: "user", Content: req.Text})
	m.mu.Unlock()
	m.addMsg(modMsg{Role: "user", Content: req.Text, Args: label})

	go func() {
		defer func() {
			m.mu.Lock()
			m.busy, m.cancel = false, nil
			m.saveLocked()
			m.mu.Unlock()
			cancel()
		}()
		m.runTurn(ctx, client)
	}()
	writeJSON(w, 202, map[string]any{"status": "ok", "model": label})
}

func (s *Server) handleModCancel(w http.ResponseWriter, r *http.Request) {
	m := s.modOr503(w)
	if m == nil {
		return
	}
	m.mu.Lock()
	if m.cancel != nil {
		m.cancel()
	}
	m.mu.Unlock()
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

func (s *Server) handleModReset(w http.ResponseWriter, r *http.Request) {
	m := s.modOr503(w)
	if m == nil {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loadLocked()
	if m.busy {
		writeJSON(w, 409, map[string]string{"error": "espere a mensagem atual terminar (ou pare)"})
		return
	}
	m.conv = modConv{ID: newConvID(), ProfileID: m.conv.ProfileID, Model: m.conv.Model}
	m.saveLocked()
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

func (s *Server) handleModBuild(w http.ResponseWriter, r *http.Request) {
	m := s.modOr503(w)
	if m == nil {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req struct {
		Confirm bool `json:"confirm"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if !req.Confirm {
		writeJSON(w, 400, map[string]string{"error": "o build precisa da sua confirmação (confirm=true)"})
		return
	}
	m.mu.Lock()
	m.loadLocked()
	if m.building {
		m.mu.Unlock()
		writeJSON(w, 409, map[string]string{"error": "já há um build em andamento"})
		return
	}
	if m.busy {
		m.mu.Unlock()
		writeJSON(w, 409, map[string]string{"error": "o modelo ainda está alterando o código — espere ou pare antes de buildar"})
		return
	}
	m.building = true
	m.build = modBuild{Status: "running", At: time.Now().Format(time.RFC3339)}
	m.mu.Unlock()
	go m.doBuild()
	writeJSON(w, 202, map[string]string{"status": "ok"})
}

func (s *Server) handleModRestart(w http.ResponseWriter, r *http.Request) {
	m := s.modOr503(w)
	if m == nil {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req struct {
		Confirm bool `json:"confirm"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if !req.Confirm {
		writeJSON(w, 400, map[string]string{"error": "o reinício precisa da sua confirmação (confirm=true)"})
		return
	}
	m.mu.Lock()
	ok := m.build.Status == "ok" && !m.building
	m.mu.Unlock()
	if !ok {
		writeJSON(w, 409, map[string]string{"error": "só dá para reiniciar depois de um build bem-sucedido"})
		return
	}
	if fi, err := os.Stat(m.ExePath); err != nil || fi.IsDir() {
		writeJSON(w, 500, map[string]string{"error": "binário não encontrado: " + m.ExePath})
		return
	}
	if m.Broker != nil {
		if err := m.Broker.AllowRestart(m.ExePath); err != nil {
			writeJSON(w, 403, map[string]string{"error": err.Error()})
			return
		}
	}
	writeJSON(w, 202, map[string]string{"status": "reiniciando"})
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	go func() {
		time.Sleep(700 * time.Millisecond)
		fmt.Println("[modificador] reiniciando com o novo binário:", m.ExePath)
		err := syscall.Exec(m.ExePath, os.Args, append(os.Environ(), m.Env...))
		m.mu.Lock()
		m.build.Log += "\n[reinício falhou] " + err.Error()
		m.mu.Unlock()
	}()
}

func (m *Modifier) clientFor(profileID, model string) (*llm.Client, string, error) {
	model = strings.TrimSpace(model)
	if m.Profiles != nil {
		var p store.LLMProfile
		var ok bool
		if profileID != "" {
			if p, ok = m.Profiles.Get(profileID); !ok {
				return nil, "", fmt.Errorf("perfil de LLM não encontrado")
			}
		} else {
			// sem perfil escolhido vale o cadastrado (ativo ou primeiro), nunca o .env
			p, ok = m.Profiles.Primary()
		}
		if ok {
			c := ClientFromProfile(p)
			if model != "" {
				c.Model = model
			}
			return c, p.Name + " · " + c.Model, nil
		}
	}
	if m.Fallback == nil {
		return nil, "", fmt.Errorf("nenhum LLM configurado — crie um perfil na aba LLM")
	}
	c := *m.Fallback
	if model != "" {
		c.Model = model
	}
	return &c, "padrão · " + c.Model, nil
}

func (m *Modifier) systemPrompt() string {
	return fmt.Sprintf(`Você é o MODIFICADOR do Cangaceiro: um engenheiro que altera o código-fonte do próprio Cangaceiro a pedido do operador. Responda sempre em português do Brasil.

Projeto: %s (módulo Go "cangaceiro", Go 1.22, sem dependências externas). Pontos de entrada: cmd/cangaceiro/main.go (flags e montagem), server/ (API HTTP; a UI inteira é server/web/index.html, embutida no binário com go:embed), agent/, llm/, tool/, store/, guard/, scope/, proxy/, programas/ (arsenal, cada um com seu go.mod).

Ferramentas: listar, ler_arquivo, buscar, escrever_arquivo, editar_arquivo, verificar_compilacao, propor_build. Caminhos são relativos à raiz do projeto; nada fora dela é acessível.

Regras:
- Leia o trecho relevante antes de editar. Prefira editar_arquivo (troca exata e única) a reescrever arquivos inteiros.
- Mudanças mínimas, no estilo do código existente (comentários em português, como o resto do projeto).
- Depois de alterar código Go, rode verificar_compilacao e corrija os erros até compilar.
- Você NÃO builda nem reinicia o Cangaceiro. Quando a mudança estiver pronta e compilando, chame propor_build com um resumo curto; o operador confirma e dispara o build pela tela (o build faz backup do binário atual antes).
- Se o pedido for ambíguo ou arriscado (apagar dados, mexer em segurança/escopo), pergunte antes de alterar.
- Ao terminar, diga em poucas linhas o que mudou e em quais arquivos.`, m.ProjectDir)
}

var modToolSpecs = []llm.Tool{
	modTool("listar", "Lista arquivos e pastas de um diretório do projeto.", `{"type":"object","properties":{"caminho":{"type":"string","description":"diretório relativo à raiz (padrão: .)"},"profundidade":{"type":"integer","description":"1 a 3 (padrão 1)"}}}`),
	modTool("ler_arquivo", "Lê um arquivo de texto do projeto, com números de linha.", `{"type":"object","properties":{"caminho":{"type":"string"},"inicio":{"type":"integer","description":"primeira linha (1 = início)"},"linhas":{"type":"integer","description":"quantas linhas (máx. 500)"}},"required":["caminho"]}`),
	modTool("buscar", "Busca uma expressão regular (sintaxe Go/RE2) nos arquivos de texto do projeto.", `{"type":"object","properties":{"padrao":{"type":"string"},"caminho":{"type":"string","description":"diretório ou arquivo (padrão: .)"},"arquivos":{"type":"string","description":"filtro glob no nome, ex.: *.go"}},"required":["padrao"]}`),
	modTool("escrever_arquivo", "Cria ou sobrescreve um arquivo inteiro do projeto.", `{"type":"object","properties":{"caminho":{"type":"string"},"conteudo":{"type":"string"}},"required":["caminho","conteudo"]}`),
	modTool("editar_arquivo", "Troca um trecho EXATO (que aparece uma única vez) de um arquivo por outro.", `{"type":"object","properties":{"caminho":{"type":"string"},"antigo":{"type":"string","description":"texto exato atual, com espaços e indentação"},"novo":{"type":"string"}},"required":["caminho","antigo","novo"]}`),
	modTool("verificar_compilacao", "Compila o projeto sem trocar o binário em uso (go build ./... e go vet ./...). Opcionalmente roda os testes.", `{"type":"object","properties":{"testes":{"type":"boolean","description":"também rodar go test ./..."},"pacotes":{"type":"string","description":"padrão de pacotes para os testes, ex.: ./server/... (padrão ./...)"}}}`),
	modTool("propor_build", "Avisa o operador que a mudança está pronta para o build. NÃO builda: o operador confirma na tela.", `{"type":"object","properties":{"resumo":{"type":"string","description":"o que mudou, em 1-3 linhas"}},"required":["resumo"]}`),
}

func modTool(name, desc, schema string) llm.Tool {
	return llm.Tool{Type: "function", Function: llm.FunctionDef{Name: name, Description: desc, Parameters: json.RawMessage(schema)}}
}

func (m *Modifier) messagesForLLM() []llm.Message {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.conv.History
	out := make([]llm.Message, 0, len(h)+1)
	out = append(out, llm.Message{Role: "system", Content: m.systemPrompt()})
	keepFull := len(h) - 24
	for i, x := range h {
		if i < keepFull && x.Role == "tool" && len(x.Content) > 600 {
			x.Content = x.Content[:600] + "\n…(saída antiga encurtada)"
		}
		out = append(out, x)
	}
	return out
}

func (m *Modifier) runTurn(ctx context.Context, client *llm.Client) {
	badJSON := 0
	for step := 0; step < modMaxSteps; step++ {
		if ctx.Err() != nil {
			m.addMsg(modMsg{Role: "note", Content: "parado pelo operador"})
			return
		}
		msg, _, err := client.Chat(ctx, m.messagesForLLM(), modToolSpecs)
		if err != nil {
			if ctx.Err() != nil {
				m.addMsg(modMsg{Role: "note", Content: "parado pelo operador"})
			} else {
				m.addMsg(modMsg{Role: "error", Content: "erro do LLM: " + err.Error()})
			}
			return
		}
		if len(msg.ToolCalls) == 0 {
			if rec := llm.ExtractToolCalls(msg.Content); len(rec) > 0 {
				msg.ToolCalls = rec
			} else if llm.LooksLikeToolCallFence(msg.Content) && badJSON < 2 {
				badJSON++
				m.mu.Lock()
				m.conv.History = append(m.conv.History, msg, llm.Message{Role: "user", Content: "O bloco de ferramenta veio com JSON inválido. Reemita a chamada com JSON válido."})
				m.mu.Unlock()
				continue
			}
		}
		for i := range msg.ToolCalls {
			if msg.ToolCalls[i].ID == "" {
				msg.ToolCalls[i].ID = fmt.Sprintf("call_%d_%d", step, i)
			}
			if msg.ToolCalls[i].Type == "" {
				msg.ToolCalls[i].Type = "function"
			}
		}
		m.mu.Lock()
		m.conv.History = append(m.conv.History, msg)
		m.mu.Unlock()

		if txt := strings.TrimSpace(msg.Content); txt != "" && (len(msg.ToolCalls) == 0 || llm.ExtractToolCalls(txt) == nil) {
			m.addMsg(modMsg{Role: "assistant", Content: txt})
		}
		if len(msg.ToolCalls) == 0 {
			if strings.TrimSpace(msg.Content) == "" {
				m.addMsg(modMsg{Role: "note", Content: "o modelo devolveu uma resposta vazia"})
			}
			return
		}
		for _, tc := range msg.ToolCalls {
			res, ok := m.execTool(ctx, tc.Function.Name, tc.Function.Arguments)
			m.addMsg(modMsg{Role: "tool", Tool: tc.Function.Name, Args: trunc(tc.Function.Arguments, 4000), Content: trunc(res, 6000), Ok: ok})
			m.mu.Lock()
			m.conv.History = append(m.conv.History, llm.Message{Role: "tool", ToolCallID: tc.ID, Name: tc.Function.Name, Content: trunc(res, modMaxToolOut)})
			m.mu.Unlock()
		}
	}
	m.addMsg(modMsg{Role: "note", Content: fmt.Sprintf("limite de %d passos atingido — mande outra mensagem para continuar", modMaxSteps)})
}

func (m *Modifier) execTool(ctx context.Context, name, rawArgs string) (string, bool) {
	var a map[string]any
	if strings.TrimSpace(rawArgs) != "" {
		if err := json.Unmarshal([]byte(rawArgs), &a); err != nil {
			return "argumentos inválidos (JSON): " + err.Error(), false
		}
	}
	str := func(k string) string { v, _ := a[k].(string); return v }
	num := func(k string) int { v, _ := a[k].(float64); return int(v) }
	var (
		out string
		err error
	)
	switch name {
	case "listar":
		out, err = m.toolList(str("caminho"), num("profundidade"))
	case "ler_arquivo":
		out, err = m.toolRead(str("caminho"), num("inicio"), num("linhas"))
	case "buscar":
		out, err = m.toolSearch(str("padrao"), str("caminho"), str("arquivos"))
	case "escrever_arquivo":
		out, err = m.toolWrite(str("caminho"), str("conteudo"))
	case "editar_arquivo":
		out, err = m.toolEdit(str("caminho"), str("antigo"), str("novo"))
	case "verificar_compilacao":
		t, _ := a["testes"].(bool)
		out, err = m.toolCheck(ctx, t, str("pacotes"))
	case "propor_build":
		resumo := strings.TrimSpace(str("resumo"))
		m.mu.Lock()
		m.conv.Proposal = resumo
		m.mu.Unlock()
		out = "Proposta registrada. O operador vai revisar e confirmar o build pela tela."
	default:
		err = fmt.Errorf("ferramenta desconhecida: %s", name)
	}
	if err != nil {
		if out != "" {
			return out + "\n\nERRO: " + err.Error(), false
		}
		return "ERRO: " + err.Error(), false
	}
	return out, true
}

func (m *Modifier) root() (string, error) {
	abs, err := filepath.Abs(m.ProjectDir)
	if err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	return abs, nil
}

func (m *Modifier) resolve(p string) (abs, rel string, err error) {
	root, err := m.root()
	if err != nil {
		return "", "", err
	}
	p = strings.TrimSpace(p)
	if p == "" {
		p = "."
	}
	var cand string
	if filepath.IsAbs(p) {
		cand = filepath.Clean(p)
	} else {
		cand = filepath.Join(root, p)
	}
	real, rest := cand, ""
	for {
		if r, e := filepath.EvalSymlinks(real); e == nil {
			real = filepath.Join(r, rest)
			break
		}
		parent := filepath.Dir(real)
		if parent == real {
			break
		}
		rest = filepath.Join(filepath.Base(real), rest)
		real = parent
	}
	rel, err = filepath.Rel(root, real)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", "", fmt.Errorf("caminho fora do projeto: %s", p)
	}
	return real, filepath.ToSlash(rel), nil
}

func (m *Modifier) writable(abs, rel string) error {
	if rel == ".git" || strings.HasPrefix(rel, ".git/") {
		return fmt.Errorf("não altero o .git")
	}
	if exe, err := filepath.Abs(m.ExePath); err == nil {
		if real, e := filepath.EvalSymlinks(exe); e == nil {
			exe = real
		}
		if abs == exe || strings.HasPrefix(abs, exe+".bak") || strings.HasPrefix(abs, exe+".novo") {
			return fmt.Errorf("o binário e seus backups só mudam pelo build confirmado")
		}
	}
	if dd, err := filepath.Abs(filepath.Join(m.DataDir, "modificador")); err == nil {
		if real, e := filepath.EvalSymlinks(dd); e == nil {
			dd = real
		}
		if abs == dd || strings.HasPrefix(abs, dd+string(filepath.Separator)) {
			return fmt.Errorf("não altero o diretório de dados do modificador")
		}
	}
	return nil
}

var modSkipDirs = map[string]bool{".git": true, "node_modules": true, "_pwvendor": true, "seclists": true, "solve-back": true, "vendor": true}

func modSkipDir(name string) bool {
	return modSkipDirs[name] || strings.HasPrefix(name, "data") || strings.HasPrefix(name, "work")
}

func (m *Modifier) toolList(p string, depth int) (string, error) {
	abs, rel, err := m.resolve(p)
	if err != nil {
		return "", err
	}
	if depth < 1 {
		depth = 1
	}
	if depth > 3 {
		depth = 3
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s/\n", rel)
	n := 0
	var walk func(dir, indent string, d int)
	walk = func(dir, indent string, d int) {
		ents, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range ents {
			if n >= 400 {
				return
			}
			n++
			if e.IsDir() {
				fmt.Fprintf(&b, "%s%s/\n", indent, e.Name())
				if d < depth && !modSkipDir(e.Name()) {
					walk(filepath.Join(dir, e.Name()), indent+"  ", d+1)
				}
				continue
			}
			size := ""
			if fi, err := e.Info(); err == nil {
				size = fmt.Sprintf("  (%d B)", fi.Size())
			}
			fmt.Fprintf(&b, "%s%s%s\n", indent, e.Name(), size)
		}
	}
	walk(abs, "  ", 1)
	if n >= 400 {
		b.WriteString("… (lista cortada em 400 itens)\n")
	}
	return b.String(), nil
}

func isBinary(b []byte) bool {
	if len(b) > 8000 {
		b = b[:8000]
	}
	return bytes.IndexByte(b, 0) >= 0
}

func (m *Modifier) toolRead(p string, start, count int) (string, error) {
	abs, rel, err := m.resolve(p)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return "", err
	}
	if fi.IsDir() {
		return "", fmt.Errorf("%s é um diretório (use listar)", rel)
	}
	if fi.Size() > modMaxFileBytes {
		return "", fmt.Errorf("arquivo grande demais (%d B)", fi.Size())
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return "", err
	}
	if isBinary(data) {
		return "", fmt.Errorf("%s parece binário", rel)
	}
	lines := strings.Split(string(data), "\n")
	if start < 1 {
		start = 1
	}
	if count < 1 || count > modMaxReadLines {
		count = modMaxReadLines
	}
	end := start - 1 + count
	if end > len(lines) {
		end = len(lines)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s (%d linhas)\n", rel, len(lines))
	for i := start - 1; i < end; i++ {
		fmt.Fprintf(&b, "%6d\t%s\n", i+1, lines[i])
	}
	if end < len(lines) {
		fmt.Fprintf(&b, "… continua: use inicio=%d\n", end+1)
	}
	return b.String(), nil
}

func (m *Modifier) toolSearch(pattern, p, glob string) (string, error) {
	if strings.TrimSpace(pattern) == "" {
		return "", fmt.Errorf("informe o padrão")
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return "", fmt.Errorf("regex inválida: %v", err)
	}
	abs, _, err := m.resolve(p)
	if err != nil {
		return "", err
	}
	root, _ := m.root()
	var b strings.Builder
	hits := 0
	const maxHits = 150
	_ = filepath.WalkDir(abs, func(path string, d fs.DirEntry, err error) error {
		if err != nil || hits >= maxHits {
			if hits >= maxHits {
				return filepath.SkipAll
			}
			return nil
		}
		if d.IsDir() {
			if path != abs && modSkipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if glob != "" {
			if ok, _ := filepath.Match(glob, d.Name()); !ok {
				return nil
			}
		}
		fi, err := d.Info()
		if err != nil || fi.Size() > 2<<20 || !fi.Mode().IsRegular() {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return nil
		}
		defer f.Close()
		head := make([]byte, 8000)
		nh, _ := io.ReadFull(f, head)
		if isBinary(head[:nh]) {
			return nil
		}
		_, _ = f.Seek(0, io.SeekStart)
		rel, _ := filepath.Rel(root, path)
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 2<<20)
		ln := 0
		for sc.Scan() {
			ln++
			line := sc.Text()
			if re.MatchString(line) {
				hits++
				fmt.Fprintf(&b, "%s:%d: %s\n", filepath.ToSlash(rel), ln, trunc(line, 220))
				if hits >= maxHits {
					break
				}
			}
		}
		return nil
	})
	if hits == 0 {
		return "nenhuma ocorrência", nil
	}
	if hits >= maxHits {
		b.WriteString("… (cortado em 150 ocorrências; refine o padrão ou o caminho)\n")
	}
	return b.String(), nil
}

func (m *Modifier) backupSource(abs, rel string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, x := range m.conv.Backed {
		if x == rel {
			return
		}
	}
	m.conv.Backed = append(m.conv.Backed, rel)
	data, err := os.ReadFile(abs)
	if err != nil {
		return
	}
	dst := filepath.Join(m.DataDir, "modificador", "fontes", m.conv.ID, filepath.FromSlash(rel))
	if os.MkdirAll(filepath.Dir(dst), 0o755) == nil {
		_ = os.WriteFile(dst, data, 0o644)
	}
}

func (m *Modifier) markChanged(rel string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, x := range m.conv.Changed {
		if x == rel {
			return
		}
	}
	m.conv.Changed = append(m.conv.Changed, rel)
}

func (m *Modifier) toolWrite(p, content string) (string, error) {
	abs, rel, err := m.resolve(p)
	if err != nil {
		return "", err
	}
	if rel == "." {
		return "", fmt.Errorf("informe o arquivo")
	}
	if err := m.writable(abs, rel); err != nil {
		return "", err
	}
	mode := os.FileMode(0o644)
	if fi, err := os.Stat(abs); err == nil {
		if fi.IsDir() {
			return "", fmt.Errorf("%s é um diretório", rel)
		}
		mode = fi.Mode().Perm()
		m.backupSource(abs, rel)
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(abs, []byte(content), mode); err != nil {
		return "", err
	}
	m.markChanged(rel)
	return fmt.Sprintf("gravado %s (%d bytes)", rel, len(content)), nil
}

func (m *Modifier) toolEdit(p, old, repl string) (string, error) {
	abs, rel, err := m.resolve(p)
	if err != nil {
		return "", err
	}
	if err := m.writable(abs, rel); err != nil {
		return "", err
	}
	if old == "" {
		return "", fmt.Errorf("'antigo' vazio — para arquivo novo use escrever_arquivo")
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return "", err
	}
	if fi.Size() > modMaxFileBytes {
		return "", fmt.Errorf("arquivo grande demais")
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return "", err
	}
	src := string(data)
	switch n := strings.Count(src, old); n {
	case 0:
		return "", fmt.Errorf("trecho 'antigo' não encontrado em %s (confira espaços/indentação lendo o arquivo de novo)", rel)
	case 1:
	default:
		return "", fmt.Errorf("trecho 'antigo' aparece %d vezes em %s — inclua mais contexto para ficar único", n, rel)
	}
	m.backupSource(abs, rel)
	out := strings.Replace(src, old, repl, 1)
	if err := os.WriteFile(abs, []byte(out), fi.Mode().Perm()); err != nil {
		return "", err
	}
	m.markChanged(rel)
	line := strings.Count(src[:strings.Index(src, old)], "\n") + 1
	return fmt.Sprintf("editado %s (a partir da linha %d)", rel, line), nil
}

const modPkgs = `PKGS=$(go list ./... | grep -v '^cangaceiro/programas/')`

func (m *Modifier) toolCheck(ctx context.Context, tests bool, pkgs string) (string, error) {
	var b strings.Builder
	out, err := m.runGo(ctx, 8*time.Minute, modPkgs+` && go build $PKGS && echo "build ok" && go vet $PKGS && echo "vet ok"`)
	b.WriteString("$ go build + go vet (pacotes do cangaceiro, sem programas/)\n" + strings.TrimSpace(out) + "\n")
	if err != nil {
		return b.String(), fmt.Errorf("falhou: %v", err)
	}
	if tests {
		pkgs = strings.TrimSpace(pkgs)
		script := modPkgs + ` && go test -count=1 $PKGS`
		if pkgs != "" && regexp.MustCompile(`^[A-Za-z0-9_./ -]+$`).MatchString(pkgs) {
			script = "go test -count=1 " + pkgs
		}
		out, err = m.runGo(ctx, 10*time.Minute, script)
		b.WriteString("\n$ go test\n" + strings.TrimSpace(out) + "\n")
		if err != nil {
			return b.String(), fmt.Errorf("testes falharam: %v", err)
		}
	}
	return b.String(), nil
}

func (m *Modifier) runGo(ctx context.Context, timeout time.Duration, script string) (string, error) {
	root, err := m.root()
	if err != nil {
		return "", err
	}
	if m.Broker != nil {
		if err := m.Broker.AllowGoInRoot("run"); err != nil {
			return "", err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cache, _ := filepath.Abs(filepath.Join(m.DataDir, "modificador", "gocache"))
	_ = os.MkdirAll(cache, 0o755)
	// GOPATH PERSISTENTE: o projeto depende de modernc.org/sqlite (Go puro, sem
	// cgo) e não tem vendor/. Com GOPATH efêmero + GOPROXY=off o build não achava
	// a dependência e falhava sempre (4.7). Um GOPATH que sobrevive entre builds,
	// com download de módulos liberado, resolve na primeira vez e fica em cache.
	gopath, _ := filepath.Abs(filepath.Join(m.DataDir, "modificador", "gopath"))
	_ = os.MkdirAll(gopath, 0o755)

	var cmd *exec.Cmd
	if goBin, err := exec.LookPath("go"); err == nil {
		cmd = exec.CommandContext(ctx, "sh", "-c", script)
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "PATH="+filepath.Dir(goBin)+":"+os.Getenv("PATH"),
			"GOFLAGS=-buildvcs=false", "CGO_ENABLED=0", "GOCACHE="+cache, "GOPATH="+gopath)
	} else if dockerBin, err := exec.LookPath("docker"); err == nil {
		cmd = exec.CommandContext(ctx, dockerBin,
			"run", "--rm",
			"-v", root+":/src", "-w", "/src",
			"--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
			"-v", cache+":/gocache", "-v", gopath+":/gopath",
			"-e", "GOCACHE=/gocache", "-e", "GOPATH=/gopath", "-e", "HOME=/tmp",
			"-e", "GOFLAGS=-buildvcs=false", "-e", "CGO_ENABLED=0",
			modGoImage, "sh", "-c", "export PATH=/usr/local/go/bin:$PATH; "+script)
	} else {
		return "", fmt.Errorf("sem toolchain Go: nem 'go' nem 'docker' no host")
	}
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return string(out), fmt.Errorf("estourou o tempo (%s)", timeout)
	}
	return string(out), err
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	fi, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, fi.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func (m *Modifier) doBuild() {
	var log strings.Builder
	finish := func(status, backup string) {
		m.mu.Lock()
		m.building = false
		m.build.Status = status
		m.build.Log = log.String()
		m.build.Backup = backup
		m.build.At = time.Now().Format(time.RFC3339)
		if status == "ok" {
			m.conv.Proposal = ""
		}
		m.saveLocked()
		m.mu.Unlock()
		m.addMsg(modMsg{Role: "note", Content: map[bool]string{true: "✓ build concluído", false: "✗ build falhou — veja o log"}[status == "ok"]})
	}
	root, err := m.root()
	if err != nil {
		log.WriteString(err.Error())
		finish("erro", "")
		return
	}
	bin, _ := filepath.Abs(m.ExePath)

	backup := ""
	if _, err := os.Stat(bin); err == nil {
		backup = bin + ".bak." + time.Now().Format("20060102-150405")
		if err := copyFile(bin, backup); err != nil {
			fmt.Fprintf(&log, "falha no backup de %s: %v\n", bin, err)
			finish("erro", "")
			return
		}
		fmt.Fprintf(&log, "backup: %s\n", backup)
	} else {
		fmt.Fprintf(&log, "aviso: binário atual não encontrado (%s); sem backup\n", bin)
	}

	tmpRel := ".modificador-build.novo"
	tmp := filepath.Join(root, tmpRel)
	_ = os.Remove(tmp)
	log.WriteString("$ go build -o " + tmpRel + " ./cmd/cangaceiro\n")
	out, err := m.runGo(context.Background(), 10*time.Minute, "go build -o "+tmpRel+" ./cmd/cangaceiro")
	if s := strings.TrimSpace(out); s != "" {
		log.WriteString(s + "\n")
	}
	if err != nil {
		_ = os.Remove(tmp)
		fmt.Fprintf(&log, "build falhou: %v\nO binário em uso NÃO foi alterado.\n", err)
		finish("erro", backup)
		return
	}
	if _, err := os.Stat(tmp); err != nil {
		log.WriteString("o build terminou sem erro mas o binário não apareceu\n")
		finish("erro", backup)
		return
	}

	if m.Broker != nil {
		if err := m.Broker.AllowBinarySwap(bin); err != nil {
			_ = os.Remove(tmp)
			fmt.Fprintf(&log, "troca de binário recusada pelo portão: %v\n", err)
			finish("erro", backup)
			return
		}
	}

	if err := os.Rename(tmp, bin); err != nil {
		var le *os.LinkError
		if errors.As(err, &le) {
			err = copyFile(tmp, bin+".novo")
			if err == nil {
				err = os.Rename(bin+".novo", bin)
			}
			_ = os.Remove(tmp)
		}
		if err != nil {
			fmt.Fprintf(&log, "não consegui trocar o binário: %v\n", err)
			finish("erro", backup)
			return
		}
	}
	_ = os.Chmod(bin, 0o755)
	fmt.Fprintf(&log, "novo binário: %s\nReinicie o Cangaceiro para usar a versão nova.\n", bin)
	finish("ok", backup)
}

type binBackup struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	At   string `json:"at"`
}

func (m *Modifier) binBackups(n int) []binBackup {
	bin, err := filepath.Abs(m.ExePath)
	if err != nil {
		return nil
	}
	matches, _ := filepath.Glob(bin + ".bak*")
	var out []binBackup
	for _, p := range matches {
		fi, err := os.Stat(p)
		if err != nil || fi.IsDir() {
			continue
		}
		out = append(out, binBackup{Name: filepath.Base(p), Size: fi.Size(), At: fi.ModTime().Format(time.RFC3339)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At > out[j].At })
	if len(out) > n {
		out = out[:n]
	}
	return out
}
