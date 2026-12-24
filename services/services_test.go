package services

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

type fakeRunner struct{ cmds []string }

func (f *fakeRunner) Run(_ context.Context, dir, shellCmd string, _ time.Duration) (string, error) {
	f.cmds = append(f.cmds, shellCmd)
	return "", nil
}

func svc(dir string) Service {
	return Service{
		Name: "gaiola", Dir: dir, CloneURL: "https://github.com/romulano/gaiola",
		Health: "http://127.0.0.1:65535/", Setup: []string{"make configurar", "make imagens"},
		Start: "make subir", Ready: 2 * time.Second,
	}
}

func TestEnsure_JaNoArNaoFazNada(t *testing.T) {
	fr := &fakeRunner{}
	err := Ensure(context.Background(), svc(t.TempDir()), io.Discard, fr, func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if len(fr.cmds) != 0 {
		t.Errorf("já no ar não devia rodar comando; rodou %v", fr.cmds)
	}
}

func TestEnsure_ParadoComDirSoSobe(t *testing.T) {
	fr := &fakeRunner{}
	// saúde: falsa até 'make subir' rodar, aí verdadeira
	up := false
	health := func(string) bool { return up }
	go func() { // flip após alguns comandos
		for len(fr.cmds) == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		up = true
	}()
	err := Ensure(context.Background(), svc(t.TempDir()), io.Discard, fr, health)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(fr.cmds, " | ")
	if strings.Contains(joined, "git clone") {
		t.Errorf("dir existe: não devia clonar; cmds=%v", fr.cmds)
	}
	if !strings.Contains(joined, "make subir") {
		t.Errorf("devia subir; cmds=%v", fr.cmds)
	}
}

func TestEnsure_AusenteClonaPreparaESobe(t *testing.T) {
	fr := &fakeRunner{}
	up := false
	go func() {
		for len(fr.cmds) < 4 { // clone + 2 setup + start
			time.Sleep(5 * time.Millisecond)
		}
		up = true
	}()
	absent := t.TempDir() + "/naoexiste/gaiola"
	s := svc(absent)
	err := Ensure(context.Background(), s, io.Discard, fr, func(string) bool { return up })
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(fr.cmds, " | ")
	for _, want := range []string{"git clone", "make configurar", "make imagens", "make subir"} {
		if !strings.Contains(joined, want) {
			t.Errorf("faltou %q na sequência; cmds=%v", want, fr.cmds)
		}
	}
	if !strings.HasPrefix(fr.cmds[0], "git clone") {
		t.Errorf("clone devia vir primeiro; cmds=%v", fr.cmds)
	}
}
