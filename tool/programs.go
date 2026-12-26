package tool

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"cangaceiro/broker"
	"cangaceiro/safeenv"
	"cangaceiro/sandbox"
)

type ProgramsList struct {
	Dir string
}

func (t *ProgramsList) Name() string { return "programs_list" }
func (t *ProgramsList) Description() string {
	return "Lista o ARSENAL de programas prontos (reimplementações em Go de ferramentas de pentest: " +
		"portscan, dirfuzz, jwtprobe, sqlidump, etc.). Veja o que já existe ANTES de pedir à forja algo novo. " +
		"Cada item traz nome, propósito e se já está compilado. Rode com program_run."
}
func (t *ProgramsList) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"filter":{"type":"string","description":"Filtra por substring no nome/propósito (opcional)."}}}`)
}

type ProgramInfo struct {
	Name    string `json:"name"`
	Purpose string `json:"purpose"`
	Built   bool   `json:"built"`
}

func ListArsenal(dir string) []ProgramInfo { return scanArsenal(dir) }

func (t *ProgramsList) Run(_ context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Filter string `json:"filter"`
	}
	json.Unmarshal(raw, &a)
	list := scanArsenal(t.Dir)
	flt := strings.ToLower(strings.TrimSpace(a.Filter))
	out := make([]ProgramInfo, 0, len(list))
	for _, p := range list {
		if flt != "" && !strings.Contains(strings.ToLower(p.Name), flt) && !strings.Contains(strings.ToLower(p.Purpose), flt) {
			continue
		}
		out = append(out, p)
	}
	b, _ := json.Marshal(map[string]any{"count": len(out), "dir": t.Dir, "programs": out})
	return string(b), nil
}

func scanArsenal(dir string) []ProgramInfo {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []ProgramInfo
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if !SafeToolName(name) {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, name, "main.go")); err != nil {
			continue
		}
		_, built, _ := programBinary(dir, name)
		out = append(out, ProgramInfo{Name: name, Purpose: readmePurpose(filepath.Join(dir, name, "README.md")), Built: built})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func readmePurpose(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		line = strings.TrimLeft(line, "# ")
		if i := strings.Index(line, "—"); i >= 0 {
			line = strings.TrimSpace(line[i+len("—"):])
		} else if i := strings.Index(line, " - "); i >= 0 {
			line = strings.TrimSpace(line[i+3:])
		}
		if len(line) > 160 {
			line = line[:159] + "…"
		}
		return line
	}
	return ""
}

type ProgramRun struct {
	Dir        string
	WorkDir    string
	Env        []string
	CacheDir   string
	MaxTimeout time.Duration
	MaxOutput  int
	// Broker: portão de política + auditoria para a (re)compilação sob demanda.
	Broker *broker.Broker
	// Sandbox: se != nil, o programa roda num container descartável. nil = host.
	Sandbox *sandbox.Runner
}

func (t *ProgramRun) Name() string { return "program_run" }
func (t *ProgramRun) Description() string {
	return "Executa um programa do ARSENAL (programas/) pelo nome, com argumentos de linha de comando. " +
		"Ex.: name=\"portscan\", args=\"192.168.1.10 -top 1000 -json\". Só alvos dentro do escopo. " +
		"Compila o programa se ainda não estiver compilado. Use programs_list para ver os nomes."
}
func (t *ProgramRun) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{
"name":{"type":"string","description":"Nome do programa (diretório em programas/)."},
"args":{"type":"string","description":"Argumentos de linha de comando (como você digitaria no shell)."},
"timeout_seconds":{"type":"integer","description":"Tempo máximo (padrão 120)."}
},"required":["name"]}`)
}

func (t *ProgramRun) Run(ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Name           string `json:"name"`
		Args           string `json:"args"`
		TimeoutSeconds int    `json:"timeout_seconds"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("argumentos inválidos: %w", err)
	}
	a.Name = strings.TrimSpace(a.Name)
	if !SafeToolName(a.Name) {
		return "", fmt.Errorf("nome de programa inválido: %q", a.Name)
	}
	toolDir := filepath.Join(t.Dir, a.Name)
	if _, err := os.Stat(filepath.Join(toolDir, "main.go")); err != nil {
		return "", fmt.Errorf("programa %q não existe no arsenal (use programs_list; crie com forge_program)", a.Name)
	}

	binPath, exists, stale := programBinary(t.Dir, a.Name)
	staleWarn := ""
	if !exists || stale {
		if t.Broker != nil {
			if _, err := t.Broker.CompileProgramDir(a.Name); err != nil {
				if exists {
					return "", fmt.Errorf("recompilação recusada pelo portão: %v", err)
				}
				return "", fmt.Errorf("compilação recusada pelo portão: %v", err)
			}
		}
		log, err := BuildProgram(ctx, toolDir, a.Name, t.CacheDir, 4*time.Minute)
		if err != nil {
			if exists {
				binPath = filepath.Join(toolDir, a.Name)
				staleWarn = fmt.Sprintf("[aviso: o código de %q mudou mas NÃO recompilou; executando o binário ANTIGO — o resultado pode estar desatualizado. Erro de build:\n%s]\n\n", a.Name, truncTail(log, 800))
			} else {
				return "", fmt.Errorf("não compilei %q: %v\n%s", a.Name, err, truncTail(log, 1500))
			}
		}
	}

	timeout := 120 * time.Second
	if a.TimeoutSeconds > 0 {
		timeout = time.Duration(a.TimeoutSeconds) * time.Second
	}
	if t.MaxTimeout > 0 && timeout > t.MaxTimeout {
		timeout = t.MaxTimeout
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	binForShell := binPath
	if t.Sandbox != nil {
		binForShell = t.Sandbox.ProgramBinInContainer(a.Name)
	}
	shell := shellQuote(binForShell)
	if strings.TrimSpace(a.Args) != "" {
		shell += " " + a.Args
	}

	max := t.MaxOutput
	if max <= 0 {
		max = 64 * 1024
	}

	var out []byte
	var runErr error
	truncated := false
	if t.Sandbox != nil {
		out, runErr = t.Sandbox.Run(cctx, shell)
	} else {
		cmd := exec.CommandContext(cctx, "bash", "-c", shell)
		cmd.Dir = t.WorkDir
		cmd.Env = safeenv.With(t.Env)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error {
			if cmd.Process != nil {
				return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
			return nil
		}
		cmd.WaitDelay = 5 * time.Second
		// Teto de memória na captura (ver cappedWriter em bash.go): CombinedOutput
		// bufferizava a saída inteira antes da truncagem — risco de OOM.
		cw := &cappedWriter{limit: max}
		cmd.Stdout = cw
		cmd.Stderr = cw
		runErr = cmd.Run()
		out = cw.buf
		truncated = cw.dropped
	}
	text := staleWarn + string(out)
	if len(text) > max {
		text = text[:max]
		truncated = true
	}
	if truncated {
		text += fmt.Sprintf("\n...[saída truncada em %d bytes]", max)
	}
	if cctx.Err() == context.DeadlineExceeded {
		return text + fmt.Sprintf("\n...[programa interrompido: estourou o tempo de %s]", timeout), nil
	}
	if runErr != nil {
		if text == "" {
			text = "(sem saída)"
		}
		return text + fmt.Sprintf("\n[exit: %v]", runErr), nil
	}
	if text == "" {
		text = "(sem saída; exit 0)"
	}
	return text, nil
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func truncTail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n:]
}
