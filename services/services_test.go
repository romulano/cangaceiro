package services

import (
	"context"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeRunner struct {
	mu   sync.Mutex
	cmds []string
}

func (f *fakeRunner) Run(_ context.Context, dir, shellCmd string, _ time.Duration) (string, error) {
	f.mu.Lock()
	f.cmds = append(f.cmds, shellCmd)
	f.mu.Unlock()
	return "", nil
}

// count e list leem cmds sob o mesmo mutex de Run: a goroutine que observa o
// progresso roda em paralelo com Ensure (que chama Run), então todo acesso a
// cmds precisa ser sincronizado — senão o -race acusa (e acusava).
func (f *fakeRunner) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.cmds)
}

func (f *fakeRunner) list() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.cmds...)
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
	if n := fr.count(); n != 0 {
		t.Errorf("já no ar não devia rodar comando; rodou %v", fr.list())
	}
}

func TestEnsure_ParadoComDirSoSobe(t *testing.T) {
	fr := &fakeRunner{}
	// saúde: falsa até 'make subir' rodar, aí verdadeira
	var up atomic.Bool
	health := func(string) bool { return up.Load() }
	go func() { // flip após alguns comandos
		for fr.count() == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		up.Store(true)
	}()
	err := Ensure(context.Background(), svc(t.TempDir()), io.Discard, fr, health)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(fr.list(), " | ")
	if strings.Contains(joined, "git clone") {
		t.Errorf("dir existe: não devia clonar; cmds=%v", fr.list())
	}
	if !strings.Contains(joined, "make subir") {
		t.Errorf("devia subir; cmds=%v", fr.list())
	}
}

func TestEnsure_AusenteClonaPreparaESobe(t *testing.T) {
	fr := &fakeRunner{}
	var up atomic.Bool
	go func() {
		for fr.count() < 4 { // clone + 2 setup + start
			time.Sleep(5 * time.Millisecond)
		}
		up.Store(true)
	}()
	absent := t.TempDir() + "/naoexiste/gaiola"
	s := svc(absent)
	err := Ensure(context.Background(), s, io.Discard, fr, func(string) bool { return up.Load() })
	if err != nil {
		t.Fatal(err)
	}
	cmds := fr.list()
	joined := strings.Join(cmds, " | ")
	for _, want := range []string{"git clone", "make configurar", "make imagens", "make subir"} {
		if !strings.Contains(joined, want) {
			t.Errorf("faltou %q na sequência; cmds=%v", want, cmds)
		}
	}
	if len(cmds) == 0 || !strings.HasPrefix(cmds[0], "git clone") {
		t.Errorf("clone devia vir primeiro; cmds=%v", cmds)
	}
}
