package tool

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

var buildSeq uint64

var reToolName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)

func SafeToolName(name string) bool { return reToolName.MatchString(name) }

const goImage = "golang:1.23-bookworm"

// marcaDocker é o arquivo que o Docker cria em todo contêiner. Variável só para os testes.
var marcaDocker = "/.dockerenv"

// CompiladorGo é a trava de onde se compila, por decisão do dono do projeto:
//   - Cangaceiro dentro do Docker: o Go da própria imagem (local = true);
//   - Cangaceiro na máquina: o contêiner golang, NUNCA o Go do host, nem quando ele existe.
//
// Não há plano B entre os dois: se o caminho certo falta, é erro.
func CompiladorGo() (bin string, local bool, err error) {
	if _, e := os.Stat(marcaDocker); e == nil {
		if bin, err = exec.LookPath("go"); err != nil {
			return "", true, fmt.Errorf("rodando no Docker, a compilação usa o Go da própria imagem, e o 'go' não está no PATH dela")
		}
		return bin, true, nil
	}
	if bin, err = exec.LookPath("docker"); err != nil {
		return "", false, fmt.Errorf("rodando na máquina, a compilação é feita só pelo Docker (%s), e o 'docker' não está no PATH", goImage)
	}
	return bin, false, nil
}

// BuildProgram compila toolDir, sem baixar módulos, e deixa o binário na pasta.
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

	bin, local, err := CompiladorGo()
	if err != nil {
		return "", err
	}
	script := fmt.Sprintf(`set -e; [ -f go.mod ] || go mod init %s >/dev/null 2>&1; go build -o %s .`, name, name)
	var cmd *exec.Cmd
	if local {
		cmd = exec.CommandContext(ctx, "sh", "-c", script)
		cmd.Dir = absDir
		cmd.Env = append(os.Environ(), "PATH="+filepath.Dir(bin)+":"+os.Getenv("PATH"),
			"GOPROXY=off", "GOCACHE="+absCache, "GOFLAGS=-buildvcs=false")
		// Mata o grupo de processos no cancelamento: sem Setpgid, matar o 'sh'
		// deixaria o 'go build' filho órfão.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error {
			if cmd.Process != nil {
				return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
			return nil
		}
	} else {
		cname := fmt.Sprintf("cangaceiro-build-%d-%d", os.Getpid(), atomic.AddUint64(&buildSeq, 1))
		cmd = exec.CommandContext(ctx, bin,
			"run", "--rm", "--name", cname,
			"-v", absDir+":/app", "-w", "/app",
			"--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
			"-v", absCache+":/gocache",
			"-e", "GOPROXY=off", "-e", "GOCACHE=/gocache", "-e", "GOFLAGS=-buildvcs=false",
			"-e", "GOPATH=/tmp/gopath", "-e", "HOME=/tmp",
			goImage, "sh", "-c", "export PATH=/usr/local/go/bin:$PATH; "+script)
		// Sem --name + kill, o cancelamento mataria só o cliente docker e o
		// container de build ficaria órfão rodando.
		cmd.Cancel = func() error {
			kctx, kcancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer kcancel()
			_ = exec.CommandContext(kctx, bin, "kill", cname).Run()
			if cmd.Process != nil {
				return cmd.Process.Kill()
			}
			return nil
		}
	}
	cmd.WaitDelay = 10 * time.Second
	// Teto de memória na captura (a saída de compilador é pequena, mas sem teto
	// um programa gerado hostil poderia inflá-la).
	cw := &cappedWriter{limit: 1 << 20}
	cmd.Stdout = cw
	cmd.Stderr = cw
	runErr := cmd.Run()
	text := string(cw.buf)
	if cw.dropped {
		text += "\n...[saída truncada]"
	}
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
