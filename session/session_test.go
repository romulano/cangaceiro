package session

import (
	"strings"
	"testing"
	"time"
)

func TestShellPersistsState(t *testing.T) {
	m := NewManager("", nil)
	defer m.CloseAll()
	s, err := m.Start("t", "")
	if err != nil {
		t.Fatal(err)
	}
	// descarta banner
	s.Send("", true, "", 300*time.Millisecond, 2*time.Second)

	r, err := s.Send("X=42; echo primeiro", false, "", 500*time.Millisecond, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.Output, "primeiro") {
		t.Fatalf("saída inesperada: %q", r.Output)
	}
	if !r.HaveExit || r.ExitCode != 0 {
		t.Fatalf("esperava exit 0, veio %+v", r)
	}
	// a variável sobrevive entre comandos — essa é a razão de existir
	r2, err := s.Send("echo val=$X", false, "", 500*time.Millisecond, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r2.Output, "val=42") {
		t.Fatalf("o estado não persistiu entre comandos: %q", r2.Output)
	}
}

func TestExitCodeCaptured(t *testing.T) {
	m := NewManager("", nil)
	defer m.CloseAll()
	s, _ := m.Start("t", "")
	s.Send("", true, "", 300*time.Millisecond, 2*time.Second)
	r, _ := s.Send("false", false, "", 500*time.Millisecond, 10*time.Second)
	if !r.HaveExit || r.ExitCode != 1 {
		t.Fatalf("esperava exit 1 de 'false', veio %+v", r)
	}
}

func TestRawUntil(t *testing.T) {
	m := NewManager("", nil)
	defer m.CloseAll()
	s, _ := m.Start("t", "")
	s.Send("", true, "", 300*time.Millisecond, 2*time.Second)
	// modo cru lendo até um marcador esperado
	r, _ := s.Send("printf 'linha1\\nMARCADOR\\n'", true, "MARCADOR", 500*time.Millisecond, 10*time.Second)
	if !strings.Contains(r.Output, "MARCADOR") {
		t.Fatalf("não leu até o marcador: %q", r.Output)
	}
}

func TestBackgroundOnTimeout(t *testing.T) {
	m := NewManager("", nil)
	defer m.CloseAll()
	s, _ := m.Start("t", "")
	s.Send("", true, "", 300*time.Millisecond, 2*time.Second)
	start := time.Now()
	r, _ := s.Send("sleep 5", false, "", 400*time.Millisecond, 1*time.Second)
	if !r.Backgrounded {
		t.Fatalf("esperava auto-background num comando longo, veio %+v", r)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("o auto-background não respeitou o timeout")
	}
}

func TestListAndClose(t *testing.T) {
	m := NewManager("", nil)
	defer m.CloseAll()
	m.Start("a", "")
	m.Start("b", "")
	if len(m.List()) != 2 {
		t.Fatalf("esperava 2 sessões, veio %d", len(m.List()))
	}
	if err := m.Close("a"); err != nil {
		t.Fatal(err)
	}
	if len(m.List()) != 1 {
		t.Fatalf("esperava 1 sessão após fechar, veio %d", len(m.List()))
	}
	if err := m.Close("inexistente"); err == nil {
		t.Fatal("fechar sessão inexistente devia errar")
	}
}

func TestDuplicateName(t *testing.T) {
	m := NewManager("", nil)
	defer m.CloseAll()
	m.Start("x", "")
	if _, err := m.Start("x", ""); err == nil {
		t.Fatal("nome duplicado devia errar")
	}
}
