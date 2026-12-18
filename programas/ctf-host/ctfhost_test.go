package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func linhas(s string) []string { return strings.Split(strings.TrimRight(s, "\n"), "\n") }

func TestSemNomesPreservaComentarioEEstrutura(t *testing.T) {
	arq := linhas(`# Hosts dos CTFs
# Formato: <IPv4> <hostname> [hostname...]

172.20.13.202 alvo-e.lab gitea.alvo-e.lab
172.20.9.206 alvo-a.lab
`)
	out := strings.Join(semNomes(arq, []string{"gitea.alvo-e.lab"}), "\n")
	if !strings.Contains(out, "# Hosts dos CTFs") || !strings.Contains(out, "# Formato:") {
		t.Errorf("o cabeçalho sumiu:\n%s", out)
	}
	if !strings.Contains(out, "172.20.13.202 alvo-e.lab") || strings.Contains(out, "gitea") {
		t.Errorf("removeu o nome errado:\n%s", out)
	}
	if !strings.Contains(out, "172.20.9.206 alvo-a.lab") {
		t.Errorf("mexeu em linha que não era o alvo:\n%s", out)
	}
}

func TestSemNomesRemoveLinhaQueFicaVazia(t *testing.T) {
	out := strings.Join(semNomes(linhas("172.20.9.206 alvo-a.lab\n172.20.1.1 outro.lab\n"), []string{"alvo-a.lab"}), "\n")
	if strings.Contains(out, "172.20.9.206") {
		t.Errorf("sobrou IP sem nome:\n%s", out)
	}
	if !strings.Contains(out, "outro.lab") {
		t.Errorf("levou junto o que não devia:\n%s", out)
	}
}

func TestSemNomesAceitaIPComoAlvo(t *testing.T) {
	out := strings.Join(semNomes(linhas("172.20.13.202 alvo-e.lab gitea.alvo-e.lab\n172.20.1.1 outro.lab\n"), []string{"172.20.13.202"}), "\n")
	if strings.Contains(out, "alvo-e") {
		t.Errorf("a linha do IP tinha de sair inteira:\n%s", out)
	}
	if !strings.Contains(out, "outro.lab") {
		t.Errorf("removeu demais:\n%s", out)
	}
}

func TestAddTrocaODeIPEmVezDeDuplicar(t *testing.T) {
	base := linhas("172.20.1.1 alvo.lab\n")
	novo := append(semNomes(base, []string{"alvo.lab"}), "172.20.9.9 alvo.lab")
	out := strings.Join(novo, "\n")
	if strings.Count(out, "alvo.lab") != 1 || !strings.Contains(out, "172.20.9.9 alvo.lab") {
		t.Errorf("entrada conflitante:\n%s", out)
	}
}

func TestGravarEhAtomicoENaoDeixaLixo(t *testing.T) {
	dir := t.TempDir()
	arq := filepath.Join(dir, "hosts.txt")
	if err := gravar(arq, []string{"# topo", "172.20.1.1 alvo.lab"}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(arq)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "# topo\n172.20.1.1 alvo.lab\n" {
		t.Errorf("conteúdo gravado errado: %q", string(b))
	}
	if _, err := os.Stat(arq + ".tmp"); err == nil {
		t.Error("o temporário ficou para trás")
	}
}

func TestArquivoOrigemRespeitaAVariavel(t *testing.T) {
	t.Setenv("CTF_HOSTS_FILE", "/tmp/qualquer/hosts.txt")
	got, err := arquivoOrigem()
	if err != nil || got != "/tmp/qualquer/hosts.txt" {
		t.Errorf("veio %q (%v)", got, err)
	}
}
