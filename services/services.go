// Package services sobe as dependências externas do Cangaceiro — a Gaiola (a
// memória) e o arauto (o acesso aos modelos) — a partir do git, de forma
// idempotente. No arranque ele:
//
//  1. checa a saúde de cada serviço; se já responde, não faz nada;
//  2. se o diretório local não existe, CLONA do GitHub e roda o preparo;
//  3. sobe o serviço e espera ficar saudável.
//
// É a resposta a 4.7/4.12: a integração é obrigatória e o ideal é o próprio
// Cangaceiro baixar e subir tudo. Falha aqui é registrada e NUNCA derruba o
// arranque — o fluxo segue para a abertura normal da Gaiola, que tem o próprio
// tratamento.
package services

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Service descreve uma dependência gerenciável.
type Service struct {
	Name     string
	Dir      string        // caminho local, ex.: ../gaiola
	CloneURL string        // repositório git
	Health   string        // URL para checar se está no ar
	Setup    []string      // comandos (shell), rodados UMA vez após clonar
	Start    string        // comando (shell) para subir
	SetupFor time.Duration // teto de tempo de cada passo de preparo
	StartFor time.Duration // teto de tempo do comando de subida
	Ready    time.Duration // quanto esperar ficar saudável após subir
	Hint     string        // instrução ao operador quando não sobe
}

// Runner executa um comando de shell num diretório, com teto de tempo.
type Runner interface {
	Run(ctx context.Context, dir, shellCmd string, timeout time.Duration) (string, error)
}

// Healther diz se a URL responde (qualquer resposta HTTP = de pé).
type Healther func(url string) bool

type execRunner struct{}

func (execRunner) Run(ctx context.Context, dir, shellCmd string, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, "bash", "-lc", shellCmd)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if cctx.Err() == context.DeadlineExceeded {
		return string(out), fmt.Errorf("estourou o tempo (%s)", timeout)
	}
	return string(out), err
}

// DefaultRunner roda comandos de verdade no host.
func DefaultRunner() Runner { return execRunner{} }

// DefaultHealth faz um GET curto; QUALQUER resposta HTTP conta como "no ar"
// (401/404 incluídos — o que importa é haver alguém escutando).
func DefaultHealth(url string) bool {
	if url == "" {
		return false
	}
	c := &http.Client{Timeout: 3 * time.Second}
	// não mandar o GET pelo proxy de gravação nem herdar HTTP_PROXY do ambiente
	c.Transport = &http.Transport{Proxy: nil}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	resp, err := c.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return true
}

// Ensure garante um serviço no ar. Idempotente: se já responde, retorna logo.
func Ensure(ctx context.Context, s Service, out io.Writer, run Runner, health Healther) error {
	log := func(f string, a ...any) {
		if out != nil {
			fmt.Fprintf(out, "[deps] "+f+"\n", a...)
		}
	}
	if health(s.Health) {
		log("%s já no ar (%s)", s.Name, s.Health)
		return nil
	}
	if !dirExists(s.Dir) {
		parent := filepath.Dir(s.Dir)
		if err := os.MkdirAll(parent, 0o755); err != nil {
			return fmt.Errorf("%s: criar %s: %w", s.Name, parent, err)
		}
		log("%s ausente — clonando %s", s.Name, s.CloneURL)
		if o, err := run.Run(ctx, parent, "git clone "+shellQuote(s.CloneURL)+" "+shellQuote(filepath.Base(s.Dir)), 10*time.Minute); err != nil {
			return fmt.Errorf("%s: git clone falhou: %w\n%s", s.Name, err, tail(o))
		}
		for _, step := range s.Setup {
			log("%s: preparo → %s", s.Name, step)
			if o, err := run.Run(ctx, s.Dir, step, s.SetupFor); err != nil {
				return fmt.Errorf("%s: preparo %q falhou: %w\n%s\n%s", s.Name, step, err, tail(o), s.Hint)
			}
		}
	}
	if s.Start == "" {
		return fmt.Errorf("%s não está no ar e não há comando de subida", s.Name)
	}
	log("%s: subindo → %s", s.Name, s.Start)
	if o, err := run.Run(ctx, s.Dir, s.Start, s.StartFor); err != nil {
		return fmt.Errorf("%s: subida falhou: %w\n%s\n%s", s.Name, err, tail(o), s.Hint)
	}
	ready := s.Ready
	if ready <= 0 {
		ready = 60 * time.Second
	}
	deadline := time.Now().Add(ready)
	for {
		if health(s.Health) {
			log("%s no ar", s.Name)
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s subiu mas não respondeu em %s (%s)\n%s", s.Name, ready, s.Health, s.Hint)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

func dirExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// shellQuote embrulha em aspas simples (para passar a URL/caminho a bash -lc com
// segurança), escapando aspas simples internas.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func tail(s string) string {
	const n = 1500
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n:]
}
