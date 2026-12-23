// Package session dá SESSÕES de shell PERSISTENTES e interativas às ferramentas.
//
// O bash do Cangaceiro é one-shot: cada comando nasce e morre, sem estado entre
// um e outro. Ferramentas ofensivas de verdade são interativas — msfconsole,
// sliver-client, evil-winrm, cliente mysql, um shell reverso — e a pós-exploração
// precisa SEGURAR a sessão entre passos (um `cd`, um `export`, um job em segundo
// plano, um prompt de sub-REPL).
//
// Cada Session é um processo de shell vivo. O truque da sentinela (inspirado no
// tmux.py): para um comando de shell, enviamos o comando seguido de um `echo`
// de uma SENTINELA única com o código de saída; lemos a saída até a sentinela
// aparecer — aí sabemos que o comando terminou e qual foi o exit. Para dirigir
// um sub-REPL (mysql, msf) ou um shell reverso, há o modo CRU: envia a entrada e
// lê até uma string esperada (`until`) ou até a saída ficar ociosa. Se nada
// fechar dentro do tempo, a sessão vai para SEGUNDO PLANO (auto-background):
// devolvemos o que veio e o processo segue vivo, para ser lido/alimentado depois.
//
// Sem pty: a maioria das ferramentas resolve com pipes puros. TUIs que exigem
// terminal de verdade podem não funcionar — para essas, use o sandbox/host com
// a ferramenta apropriada.
package session

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"cangaceiro/safeenv"
)

// Manager guarda as sessões ativas por nome.
type Manager struct {
	WorkDir string
	Env     []string

	mu       sync.Mutex
	sessions map[string]*Session
}

// NewManager monta um gerenciador vazio.
func NewManager(workDir string, env []string) *Manager {
	return &Manager{WorkDir: workDir, Env: env, sessions: map[string]*Session{}}
}

// Session é um processo de shell vivo com um buffer de saída acumulada.
type Session struct {
	name  string
	cmd   *exec.Cmd
	stdin io.WriteCloser

	mu     sync.Mutex
	cond   *sync.Cond
	buf    bytes.Buffer
	closed bool
	exited bool
	waiter sync.Once
	cmdStr string
	bash   bool // sessão de shell nossa (suporta sentinela de comando)
}

var sentinelSeq int64
var sentinelMu sync.Mutex

func nextSentinel() string {
	sentinelMu.Lock()
	sentinelSeq++
	n := sentinelSeq
	sentinelMu.Unlock()
	return fmt.Sprintf("__CANG_SENT_%d_%d__", time.Now().UnixNano(), n)
}

// Start cria uma sessão. command vazio abre um bash persistente (modo shell, com
// suporte a sentinela de comando). command não vazio executa esse programa via
// `bash -c` (modo cru por natureza: você dirige o programa por send/read).
func (m *Manager) Start(name, command string) (*Session, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("a sessão precisa de um nome")
	}
	m.mu.Lock()
	if _, ok := m.sessions[name]; ok {
		m.mu.Unlock()
		return nil, fmt.Errorf("já existe uma sessão chamada %q (feche com session_close ou use outro nome)", name)
	}
	m.mu.Unlock()

	pr, pw, err := os.Pipe()
	if err != nil {
		return nil, err
	}

	var cmd *exec.Cmd
	isBash := strings.TrimSpace(command) == ""
	if isBash {
		// shell persistente lendo comandos do stdin; sem rc para prompt previsível
		cmd = exec.Command("bash", "--norc", "--noprofile", "-s")
	} else {
		cmd = exec.Command("bash", "-c", command)
	}
	cmd.Dir = m.WorkDir
	cmd.Env = safeenv.With(m.Env)
	cmd.Stdout = pw
	cmd.Stderr = pw
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		pr.Close()
		pw.Close()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		pr.Close()
		pw.Close()
		stdin.Close()
		return nil, err
	}
	// o lado de escrita do pipe pertence ao filho agora
	pw.Close()

	s := &Session{name: name, cmd: cmd, stdin: stdin, cmdStr: command, bash: isBash}
	s.cond = sync.NewCond(&s.mu)

	// bomba: copia a saída do processo para o buffer e notifica leitores
	go func() {
		chunk := make([]byte, 4096)
		for {
			n, err := pr.Read(chunk)
			if n > 0 {
				s.mu.Lock()
				s.buf.Write(chunk[:n])
				s.cond.Broadcast()
				s.mu.Unlock()
			}
			if err != nil {
				break
			}
		}
		pr.Close()
		s.mu.Lock()
		s.exited = true
		s.cond.Broadcast()
		s.mu.Unlock()
	}()

	m.mu.Lock()
	m.sessions[name] = s
	m.mu.Unlock()
	return s, nil
}

// Get devolve a sessão pelo nome.
func (m *Manager) Get(name string) (*Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[strings.TrimSpace(name)]
	return s, ok
}

// List devolve os nomes das sessões ativas.
func (m *Manager) List() []SessionInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]SessionInfo, 0, len(m.sessions))
	for name, s := range m.sessions {
		s.mu.Lock()
		out = append(out, SessionInfo{Name: name, Command: s.cmdStr, Shell: s.bash, Exited: s.exited, Pending: s.buf.Len()})
		s.mu.Unlock()
	}
	return out
}

// SessionInfo resume o estado de uma sessão.
type SessionInfo struct {
	Name    string `json:"name"`
	Command string `json:"command,omitempty"`
	Shell   bool   `json:"shell"`
	Exited  bool   `json:"exited"`
	Pending int    `json:"pending_bytes"`
}

// Close mata a sessão e a remove do gerenciador.
func (m *Manager) Close(name string) error {
	m.mu.Lock()
	s, ok := m.sessions[strings.TrimSpace(name)]
	if ok {
		delete(m.sessions, strings.TrimSpace(name))
	}
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("sessão %q não existe", name)
	}
	s.kill()
	return nil
}

// CloseAll encerra todas as sessões (ex.: no shutdown).
func (m *Manager) CloseAll() {
	m.mu.Lock()
	all := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		all = append(all, s)
	}
	m.sessions = map[string]*Session{}
	m.mu.Unlock()
	for _, s := range all {
		s.kill()
	}
}

func (s *Session) kill() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()
	s.stdin.Close()
	if s.cmd.Process != nil {
		syscall.Kill(-s.cmd.Process.Pid, syscall.SIGKILL)
	}
	s.waiter.Do(func() { go s.cmd.Wait() })
}

// drainLocked remove e devolve o buffer acumulado. Chamador segura s.mu.
func (s *Session) drainLocked() string {
	out := s.buf.String()
	s.buf.Reset()
	return out
}

// Read devolve a saída acumulada ainda não lida (não bloqueia).
func (s *Session) Read() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.drainLocked()
}

// Result é o retorno de Send.
type Result struct {
	Output       string
	ExitCode     int
	HaveExit     bool
	Backgrounded bool // o fechamento não chegou no tempo; a sessão segue viva
	Exited       bool // o processo da sessão terminou
}

// Send escreve input na sessão e lê a saída conforme o modo:
//   - shell (raw=false, sessão bash): acrescenta uma sentinela de fim-de-comando
//     e lê ATÉ ela, devolvendo a saída limpa e o exit code;
//   - cru (raw=true, ou `until` != "", ou sessão de comando): envia e lê até
//     `until` aparecer (se dado) ou a saída ficar ociosa por `idle`.
//
// Em qualquer caso, se nada fechar dentro de `timeout`, a sessão vai a segundo
// plano: devolve o parcial com Backgrounded=true e o processo segue vivo.
func (s *Session) Send(input string, raw bool, until string, idle, timeout time.Duration) (Result, error) {
	s.mu.Lock()
	if s.closed || s.exited {
		out := s.drainLocked()
		s.mu.Unlock()
		return Result{Output: out, Exited: true}, fmt.Errorf("a sessão já terminou")
	}
	// descarta qualquer banner pendente de antes do comando
	s.drainLocked()
	s.mu.Unlock()

	useSentinel := s.bash && !raw && until == ""
	sent := ""
	toWrite := input
	if useSentinel {
		sent = nextSentinel()
		// ; garante o echo mesmo que o comando não termine em nova linha
		toWrite = input + "\n" + "printf '%s%d\\n' " + sent + " \"$?\"\n"
	} else if !strings.HasSuffix(toWrite, "\n") {
		toWrite += "\n"
	}

	if _, err := io.WriteString(s.stdin, toWrite); err != nil {
		return Result{}, fmt.Errorf("falha ao escrever na sessão: %w", err)
	}

	if idle <= 0 {
		idle = 700 * time.Millisecond
	}
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	deadline := time.Now().Add(timeout)

	var acc strings.Builder
	lastData := time.Now()

	// goroutine de despertar periódico para respeitar idle/timeout mesmo sem dados
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				s.mu.Lock()
				s.cond.Broadcast()
				s.mu.Unlock()
			}
		}
	}()

	for {
		s.mu.Lock()
		for s.buf.Len() == 0 && !s.exited {
			if time.Now().After(deadline) {
				break
			}
			s.cond.Wait()
		}
		chunk := s.drainLocked()
		exited := s.exited
		s.mu.Unlock()

		if chunk != "" {
			acc.WriteString(chunk)
			lastData = time.Now()
		}

		cur := acc.String()

		if useSentinel {
			if out, code, ok := extractSentinel(cur, sent); ok {
				return Result{Output: out, ExitCode: code, HaveExit: true}, nil
			}
		} else if until != "" {
			if strings.Contains(cur, until) {
				return Result{Output: cur}, nil
			}
		}

		if exited {
			out := cur
			if useSentinel {
				if o, code, ok := extractSentinel(cur, sent); ok {
					return Result{Output: o, ExitCode: code, HaveExit: true, Exited: true}, nil
				}
			}
			return Result{Output: out, Exited: true}, nil
		}

		now := time.Now()
		if now.After(deadline) {
			return Result{Output: cur, Backgrounded: true}, nil
		}
		// modo cru sem `until`: fecha por ociosidade
		if !useSentinel && until == "" && chunk == "" && now.Sub(lastData) >= idle && cur != "" {
			return Result{Output: cur}, nil
		}
	}
}

// extractSentinel procura a linha da sentinela; se achar, devolve a saída ANTES
// dela e o exit code que vem logo após o nome da sentinela.
func extractSentinel(s, sent string) (string, int, bool) {
	i := strings.Index(s, sent)
	if i < 0 {
		return "", 0, false
	}
	before := s[:i]
	after := s[i+len(sent):]
	// o código vai até a primeira nova linha
	code := 0
	if j := strings.IndexAny(after, "\r\n"); j >= 0 {
		fmt.Sscanf(strings.TrimSpace(after[:j]), "%d", &code)
	} else {
		fmt.Sscanf(strings.TrimSpace(after), "%d", &code)
	}
	// remove a nova linha que o shell colocou antes do printf, se o comando não a deu
	before = strings.TrimRight(before, "\r\n")
	return before, code, true
}
