package tool

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// comandoFalso põe no PATH um comando que anota a chamada e cria o binário esperado.
func comandoFalso(t *testing.T, bin, nome, saida string) string {
	t.Helper()
	anota := filepath.Join(bin, nome+".log")
	script := "#!/bin/sh\necho \"$@\" >> '" + anota + "'\n: > '" + saida + "'\n"
	if err := os.WriteFile(filepath.Join(bin, nome), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return anota
}

// A trava: no Docker, só o Go da imagem; na máquina, só o contêiner golang. Sem plano B.
func TestTravaDoCompilador(t *testing.T) {
	antes := marcaDocker
	t.Cleanup(func() { marcaDocker = antes })
	for _, c := range []struct {
		nome, usa, outro string
		noDocker         bool
	}{{"máquina", "docker", "go", false}, {"docker", "go", "docker", true}} {
		t.Run(c.nome, func(t *testing.T) {
			bin, dir := t.TempDir(), t.TempDir()
			marcaDocker = filepath.Join(bin, "marca")
			if c.noDocker {
				os.WriteFile(marcaDocker, nil, 0o644)
			}
			saida := filepath.Join(dir, "prog")
			certo, errado := comandoFalso(t, bin, c.usa, saida), comandoFalso(t, bin, c.outro, saida)
			t.Setenv("PATH", bin+":/usr/bin:/bin")
			compilar := func() error {
				_, err := BuildProgram(context.Background(), dir, "prog", t.TempDir(), time.Minute)
				return err
			}
			if err := compilar(); err != nil {
				t.Fatal(err)
			}
			if b, _ := os.ReadFile(certo); !strings.Contains(string(b), "build -o prog") {
				t.Errorf("não compilou por %s: %q", c.usa, b)
			}
			t.Setenv("PATH", bin)
			os.Remove(filepath.Join(bin, c.usa))
			if err := compilar(); err == nil {
				t.Errorf("sem %s devia recusar", c.usa)
			}
			if _, err := os.Stat(errado); err == nil {
				t.Errorf("usou %s", c.outro)
			}
		})
	}
}
