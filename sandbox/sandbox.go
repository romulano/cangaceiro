// Package sandbox dá um backend de execução OPCIONAL em container descartável
// para as ferramentas que rodam comandos (bash, program_run).
//
// Por padrão o Cangaceiro executa no HOST, com os privilégios do processo — é o
// modo de laboratório, de que a VPN do painel depende. Quando o alvo/entrada é
// hostil, ligar o sandbox (-sandbox) passa cada comando para um container
// efêmero (--rm), numa rede docker dedicada, com a MESMA saída HTTP(S) do host:
// o tráfego sai pelo proxy de gravação (host.docker.internal:porta) com a CA
// injetada, herdando o proxy/VPN da tarefa. O diretório de trabalho e o arsenal
// são montados, então arquivos e binários forjados continuam acessíveis.
//
// Limite honesto: só o tráfego HTTP(S) que respeita HTTP_PROXY herda a VPN
// (vai pelo proxy do host). Tráfego de socket cru (nmap -sS, conexões diretas)
// sai pela NAT da rede docker — que só passa pela VPN se o roteamento do host
// mandar a ponte docker pela VPN. O sandbox CONTÉM o processo; não garante que
// todo pacote cru saia pela VPN.
package sandbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"
)

// Config descreve o backend de container. WorkDir e ProgsDir são caminhos do
// HOST; dentro do container viram /work e /programas.
type Config struct {
	Image      string   // imagem do container (ex.: cangaceiro-sandbox, kalilinux/kali-rolling)
	Network    string   // rede docker dedicada; "" = bridge padrão
	DockerBin  string   // caminho do docker (resolvido); "" = procura no PATH
	WorkDir    string   // dir de trabalho do host -> /work
	ProgsDir   string   // dir do arsenal do host -> /programas (ro)
	CACertHost string   // caminho da CA do proxy no host -> /sandbox-ca/ca.crt (ro)
	Env        []string // env base (proxy etc.); URLs 127.0.0.1/localhost são reescritas p/ host.docker.internal
	Memory     string   // limite de memória (ex.: "2g"); "" = sem limite
	PidsLimit  int      // limite de PIDs; 0 = padrão do docker
}

// Runner executa comandos no container conforme a Config.
type Runner struct {
	cfg       Config
	dockerBin string
}

// ContainerWork e ContainerProgs são os pontos de montagem dentro do container.
const (
	ContainerWork  = "/work"
	ContainerProgs = "/programas"
	ContainerCA    = "/sandbox-ca/ca.crt"
)

// New monta o runner e resolve o binário docker. Erra se docker não existir no
// PATH (o chamador deve então cair no modo host e avisar).
func New(cfg Config) (*Runner, error) {
	bin := cfg.DockerBin
	if bin == "" {
		b, err := exec.LookPath("docker")
		if err != nil {
			return nil, fmt.Errorf("sandbox pediu docker mas não há 'docker' no PATH: %w", err)
		}
		bin = b
	}
	if strings.TrimSpace(cfg.Image) == "" {
		return nil, fmt.Errorf("sandbox sem imagem configurada")
	}
	return &Runner{cfg: cfg, dockerBin: bin}, nil
}

// Image devolve a imagem em uso.
func (r *Runner) Image() string { return r.cfg.Image }

// Network devolve a rede em uso ("" = bridge padrão).
func (r *Runner) Network() string { return r.cfg.Network }

// Args monta o argv do docker para rodar `shellCmd` via bash -c no container.
// Exposto para teste e para quem precise inspecionar a invocação.
func (r *Runner) Args(shellCmd string) []string {
	return r.argsNamed("", shellCmd)
}

// argsNamed é o Args com um --name opcional (vazio = omite, preservando o Args
// público puro usado em testes). Run usa um nome para poder matar o container no
// cancelamento.
func (r *Runner) argsNamed(name, shellCmd string) []string {
	args := []string{"run", "--rm", "-i"}
	if name != "" {
		args = append(args, "--name", name)
	}
	if r.cfg.Network != "" {
		args = append(args, "--network", r.cfg.Network)
	}
	// alcança o proxy de gravação do host
	args = append(args, "--add-host", "host.docker.internal:host-gateway")
	if r.cfg.Memory != "" {
		args = append(args, "--memory", r.cfg.Memory)
	}
	if r.cfg.PidsLimit > 0 {
		args = append(args, "--pids-limit", fmt.Sprintf("%d", r.cfg.PidsLimit))
	}
	if r.cfg.WorkDir != "" {
		args = append(args, "-v", r.cfg.WorkDir+":"+ContainerWork, "-w", ContainerWork)
	}
	if r.cfg.ProgsDir != "" {
		args = append(args, "-v", r.cfg.ProgsDir+":"+ContainerProgs+":ro")
	}
	caContainer := ""
	if r.cfg.CACertHost != "" {
		args = append(args, "-v", r.cfg.CACertHost+":"+ContainerCA+":ro")
		caContainer = ContainerCA
	}
	for _, e := range translateEnv(r.cfg.Env, caContainer) {
		args = append(args, "-e", e)
	}
	args = append(args, r.cfg.Image, "bash", "-c", shellCmd)
	return args
}

var sbxSeq uint64

// sandboxOutputCap limita quanto da saída do container seguramos na memória do
// HOST. CombinedOutput não tinha teto: um comando que despeja GBs no stdout
// estourava a memória do host (o --memory limita o container, não a captura do
// host). 64 MiB é muito além de qualquer saída real (o chamador exibe só ~64 KiB).
const sandboxOutputCap = 64 << 20

// Run roda o comando de shell no container e devolve a saída combinada. O erro
// é o erro de execução do processo docker (ou do comando, via exit code).
func (r *Runner) Run(ctx context.Context, shellCmd string) ([]byte, error) {
	name := fmt.Sprintf("cangaceiro-sbx-%d-%d", os.Getpid(), atomic.AddUint64(&sbxSeq, 1))
	cmd := exec.CommandContext(ctx, r.dockerBin, r.argsNamed(name, shellCmd)...)
	// No cancelamento/timeout, matar o cliente `docker run` NÃO para o container
	// (o --rm é client-side; o container ficaria órfão rodando). Mata o container
	// pelo nome — o --rm então o remove — e só depois mata o cliente.
	cmd.Cancel = func() error {
		kctx, kcancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer kcancel()
		_ = exec.CommandContext(kctx, r.dockerBin, "kill", name).Run()
		if cmd.Process != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = 10 * time.Second
	cw := &capBuf{limit: sandboxOutputCap}
	cmd.Stdout = cw
	cmd.Stderr = cw
	err := cmd.Run()
	return cw.buf, err
}

// capBuf acumula no máximo limit bytes e descarta o resto sem erro (ver
// cappedWriter em tool/bash.go). Mesmo ponteiro em Stdout e Stderr → o os/exec
// compartilha um pipe e serializa os Write.
type capBuf struct {
	buf   []byte
	limit int
}

func (c *capBuf) Write(p []byte) (int, error) {
	if avail := c.limit - len(c.buf); avail > 0 {
		if len(p) < avail {
			avail = len(p)
		}
		c.buf = append(c.buf, p[:avail]...)
	}
	return len(p), nil
}

// ProgramBinInContainer traduz o binário do arsenal para o caminho montado.
func (r *Runner) ProgramBinInContainer(name string) string {
	return ContainerProgs + "/" + name + "/" + name
}

// translateEnv reescreve, para cada variável de ambiente:
//   - URLs de proxy apontando para 127.0.0.1/localhost -> host.docker.internal
//     (dentro do container, o loopback é do próprio container, não do host);
//   - caminhos de CA do host -> o caminho montado no container.
func translateEnv(env []string, caContainer string) []string {
	caKeys := map[string]bool{
		"SSL_CERT_FILE": true, "CURL_CA_BUNDLE": true, "REQUESTS_CA_BUNDLE": true,
		"GIT_SSL_CAINFO": true, "NODE_EXTRA_CA_CERTS": true,
	}
	out := make([]string, 0, len(env))
	for _, e := range env {
		k, v, ok := strings.Cut(e, "=")
		if !ok {
			out = append(out, e)
			continue
		}
		if caContainer != "" && caKeys[k] {
			out = append(out, k+"="+caContainer)
			continue
		}
		v = rewriteLoopback(v)
		out = append(out, k+"="+v)
	}
	return out
}

func rewriteLoopback(v string) string {
	v = strings.ReplaceAll(v, "127.0.0.1", "host.docker.internal")
	v = strings.ReplaceAll(v, "localhost", "host.docker.internal")
	return v
}
