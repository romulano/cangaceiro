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
	"os/exec"
	"strings"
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
	args := []string{"run", "--rm", "-i"}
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

// Run roda o comando de shell no container e devolve a saída combinada. O erro
// é o erro de execução do processo docker (ou do comando, via exit code).
func (r *Runner) Run(ctx context.Context, shellCmd string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, r.dockerBin, r.Args(shellCmd)...)
	return cmd.CombinedOutput()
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
