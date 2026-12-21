package sandbox

import (
	"strings"
	"testing"
)

func testRunner() *Runner {
	return &Runner{
		dockerBin: "docker",
		cfg: Config{
			Image:      "kalilinux/kali-rolling",
			Network:    "cang_sandbox",
			WorkDir:    "/host/work",
			ProgsDir:   "/host/programas",
			CACertHost: "/host/ca.crt",
			Env: []string{
				"HTTP_PROXY=http://127.0.0.1:8788",
				"HTTPS_PROXY=http://127.0.0.1:8788",
				"SSL_CERT_FILE=/host/ca.crt",
				"NO_PROXY=",
			},
		},
	}
}

func join(a []string) string { return strings.Join(a, " ") }

func TestArgsMountsAndNetwork(t *testing.T) {
	a := join(testRunner().Args("id"))
	for _, want := range []string{
		"run --rm -i",
		"--network cang_sandbox",
		"--add-host host.docker.internal:host-gateway",
		"/host/work:" + ContainerWork,
		"/host/programas:" + ContainerProgs + ":ro",
		"/host/ca.crt:" + ContainerCA + ":ro",
		"kalilinux/kali-rolling bash -c id",
	} {
		if !strings.Contains(a, want) {
			t.Errorf("argv não contém %q:\n%s", want, a)
		}
	}
}

func TestArgsRewritesLoopbackProxy(t *testing.T) {
	a := join(testRunner().Args("curl http://alvo/"))
	if strings.Contains(a, "127.0.0.1:8788") {
		t.Errorf("proxy loopback não foi reescrito para host.docker.internal:\n%s", a)
	}
	if !strings.Contains(a, "HTTP_PROXY=http://host.docker.internal:8788") {
		t.Errorf("faltou o proxy reescrito:\n%s", a)
	}
}

func TestArgsRewritesCAPath(t *testing.T) {
	a := join(testRunner().Args("x"))
	if !strings.Contains(a, "SSL_CERT_FILE="+ContainerCA) {
		t.Errorf("caminho da CA não foi remontado para o container:\n%s", a)
	}
	if strings.Contains(a, "SSL_CERT_FILE=/host/ca.crt") {
		t.Errorf("caminho da CA do host vazou para dentro do container:\n%s", a)
	}
}

func TestProgramBinInContainer(t *testing.T) {
	got := testRunner().ProgramBinInContainer("portscan")
	if got != ContainerProgs+"/portscan/portscan" {
		t.Errorf("caminho do binário no container inesperado: %s", got)
	}
}

func TestNewRequiresImage(t *testing.T) {
	if _, err := New(Config{DockerBin: "docker"}); err == nil {
		t.Error("New sem imagem devia falhar")
	}
}
