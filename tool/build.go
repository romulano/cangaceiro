package tool

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var reToolName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)

func SafeToolName(name string) bool { return reToolName.MatchString(name) }

func BuildProgram(ctx context.Context, toolDir, name, cacheDir string, timeout time.Duration) (string, error) {
	if !SafeToolName(name) {
		return "", fmt.Errorf("nome de ferramenta inválido: %q", name)
	}
	absDir, err := filepath.Abs(toolDir)
	if err != nil {
		return "", err
	}
	if fi, err := os.Stat(absDir); err != nil || !fi.IsDir() {
		return "", fmt.Errorf("diretório da ferramenta não existe: %s", absDir)
	}
	if timeout <= 0 {
		timeout = 4 * time.Minute
	}
	if cacheDir == "" {
		cacheDir = filepath.Join(os.TempDir(), "cangaceiro-gocache")
	}
	absCache, _ := filepath.Abs(cacheDir)
	os.MkdirAll(absCache, 0o755)

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	inner := fmt.Sprintf(`export PATH="/usr/local/go/bin:/go/bin:$PATH"; set -e; cd /app; [ -f go.mod ] || go mod init %s >/dev/null 2>&1; GOFLAGS=-buildvcs=false go build -o %s .`, name, name)

	var hostLog string
	if goBin, err := exec.LookPath("go"); err == nil {
		shell := fmt.Sprintf(`cd %q; [ -f go.mod ] || %q mod init %s >/dev/null 2>&1; GOFLAGS=-buildvcs=false %q build -o %s .`,
			absDir, goBin, name, goBin, name)
		cmd := exec.CommandContext(ctx, "bash", "-lc", shell)
		cmd.Env = append(os.Environ(),
			"GOPROXY=off", "GOCACHE="+absCache, "GOFLAGS=-buildvcs=false")
		out, runErr := cmd.CombinedOutput()
		if runErr == nil {
			if _, statErr := os.Stat(filepath.Join(absDir, name)); statErr == nil {
				return string(out), nil
			}
		}
		hostLog = string(out)
	}

	dockerBin, err := exec.LookPath("docker")
	if err != nil {
		if hostLog != "" {
			return hostLog, fmt.Errorf("go do host falhou e não há 'docker' para o fallback")
		}
		return "", fmt.Errorf("sem toolchain Go: nem 'go' (funcional) nem 'docker' no host")
	}
	args := []string{
		"run", "--rm",
		"-v", absDir + ":/app", "-w", "/app",
		"--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"-v", absCache + ":/gocache",
		"-e", "GOPROXY=off", "-e", "GOCACHE=/gocache",
		"-e", "GOPATH=/tmp/gopath", "-e", "HOME=/tmp",
		"golang:1.23-bookworm", "bash", "-lc", inner,
	}
	cmd := exec.CommandContext(ctx, dockerBin, args...)
	out, runErr := cmd.CombinedOutput()
	text := string(out)
	if ctx.Err() == context.DeadlineExceeded {
		return text, fmt.Errorf("compilação estourou o tempo (%s)", timeout)
	}
	if runErr != nil {
		return text, fmt.Errorf("falha ao compilar %s: %w", name, runErr)
	}
	if _, err := os.Stat(filepath.Join(absDir, name)); err != nil {
		return text, fmt.Errorf("compilou sem erro mas o binário %s não apareceu", name)
	}
	return text, nil
}

func programBinary(dir, name string) (path string, exists, stale bool) {
	path = filepath.Join(dir, name, name)
	bi, err := os.Stat(path)
	if err != nil {
		return path, false, false
	}
	exists = true
	srcDir := filepath.Join(dir, name)
	entries, _ := os.ReadDir(srcDir)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		if fi, err := e.Info(); err == nil && fi.ModTime().After(bi.ModTime()) {
			stale = true
			break
		}
	}
	return path, exists, stale
}
