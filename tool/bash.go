package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"syscall"
	"time"

	"cangaceiro/safeenv"
	"cangaceiro/sandbox"
)

type Bash struct {
	WorkDir    string
	Env        []string
	MaxOutput  int
	MaxTimeout time.Duration
	// Sandbox: se != nil, o comando roda num container descartável em vez do
	// host (Tier de isolamento opcional). nil = executa no host como antes.
	Sandbox *sandbox.Runner
}

type bashArgs struct {
	Command        string `json:"command"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

func (b *Bash) Name() string { return "bash" }

func (b *Bash) Description() string {
	return "Executa um comando de shell no host e devolve a saída combinada (stdout+stderr). " +
		"Use para rodar ferramentas de linha de comando. Sempre dentro do escopo autorizado. " +
		"Comandos interativos não são suportados; redirecione a entrada se precisar."
}

func (b *Bash) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "command": {"type": "string", "description": "O comando de shell a executar (bash -c)."},
    "timeout_seconds": {"type": "integer", "description": "Tempo máximo em segundos (opcional; padrão 120)."}
  },
  "required": ["command"]
}`)
}

func (b *Bash) Run(ctx context.Context, raw json.RawMessage) (string, error) {
	var a bashArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("argumentos inválidos: %w", err)
	}
	if a.Command == "" {
		return "", fmt.Errorf("comando vazio")
	}

	timeout := 120 * time.Second
	if a.TimeoutSeconds > 0 {
		timeout = time.Duration(a.TimeoutSeconds) * time.Second
	}
	if b.MaxTimeout > 0 && timeout > b.MaxTimeout {
		timeout = b.MaxTimeout
	}

	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	max := b.MaxOutput
	if max <= 0 {
		max = 64 * 1024
	}

	var out []byte
	var runErr error
	truncated := false
	if b.Sandbox != nil {
		out, runErr = b.Sandbox.Run(cctx, a.Command)
	} else {
		cmd := exec.CommandContext(cctx, "bash", "-c", a.Command)
		cmd.Dir = b.WorkDir
		cmd.Env = safeenv.With(b.Env)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error {
			if cmd.Process != nil {
				return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
			return nil
		}
		cmd.WaitDelay = 5 * time.Second
		// Captura com teto de memória: CombinedOutput bufferizava TODA a saída na
		// memória antes de a truncagem de exibição rodar — um comando tagarela
		// podia estourar a memória (OOM). O mesmo *cappedWriter em Stdout e Stderr
		// faz o os/exec compartilhar um único pipe (sem corrida).
		cw := &cappedWriter{limit: max}
		cmd.Stdout = cw
		cmd.Stderr = cw
		runErr = cmd.Run()
		out = cw.buf
		truncated = cw.dropped
	}
	text := string(out)
	if len(text) > max {
		text = text[:max]
		truncated = true
	}
	if truncated {
		text += fmt.Sprintf("\n...[saída truncada em %d bytes]", max)
	}

	if cctx.Err() == context.DeadlineExceeded {
		return text + fmt.Sprintf("\n...[comando interrompido: estourou o tempo de %s]", timeout), nil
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

// cappedWriter acumula no máximo `limit` bytes e descarta o excedente sem erro
// (devolve len(p)), para não quebrar o processo filho com SIGPIPE. Usado como
// Stdout/Stderr de um exec.Cmd no lugar de CombinedOutput, limita o pico de
// memória à exibição. Quando o mesmo ponteiro é atribuído a Stdout e Stderr, o
// os/exec compartilha um único descritor e serializa os Write — sem corrida.
type cappedWriter struct {
	buf     []byte
	limit   int
	dropped bool
}

func (c *cappedWriter) Write(p []byte) (int, error) {
	avail := c.limit - len(c.buf)
	if avail <= 0 {
		c.dropped = true
		return len(p), nil
	}
	if len(p) <= avail {
		c.buf = append(c.buf, p...)
		return len(p), nil
	}
	c.buf = append(c.buf, p[:avail]...)
	c.dropped = true
	return len(p), nil
}
