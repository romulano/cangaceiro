package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newTestModifier(t *testing.T) (*Modifier, string) {
	t.Helper()
	root := t.TempDir()
	data := filepath.Join(root, "data")
	if err := os.MkdirAll(filepath.Join(root, "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(root, "pkg", "a.go"), []byte("package pkg\n\nconst X = 1\nconst Y = 1\n"), 0o644)
	os.WriteFile(filepath.Join(root, "cangaceiro"), []byte("bin"), 0o755)
	m := &Modifier{ProjectDir: root, DataDir: data, ExePath: filepath.Join(root, "cangaceiro")}
	m.conv.ID = "teste"
	return m, root
}

func TestModifierResolveConfina(t *testing.T) {
	m, root := newTestModifier(t)
	outside := t.TempDir()
	os.Symlink(outside, filepath.Join(root, "fuga"))

	for _, p := range []string{"../x", "/etc/passwd", "pkg/../../x", "fuga/arquivo", outside} {
		if _, _, err := m.resolve(p); err == nil {
			t.Errorf("resolve(%q) deveria recusar caminho fora do projeto", p)
		}
	}
	for _, p := range []string{".", "pkg/a.go", "novo/dir/arquivo.go", filepath.Join(root, "pkg")} {
		if _, _, err := m.resolve(p); err != nil {
			t.Errorf("resolve(%q): %v", p, err)
		}
	}
}

func TestModifierBloqueiaEscritas(t *testing.T) {
	m, _ := newTestModifier(t)
	for _, p := range []string{".git/config", "cangaceiro", "cangaceiro.bak.20260101-000000", "data/modificador/conversa.json"} {
		if _, err := m.toolWrite(p, "x"); err == nil {
			t.Errorf("escrever %q deveria ser recusado", p)
		}
	}
}

func TestModifierEditarEBackup(t *testing.T) {
	m, root := newTestModifier(t)
	if _, err := m.toolEdit("pkg/a.go", "= 1", "= 2"); err == nil || !strings.Contains(err.Error(), "2 vezes") {
		t.Fatalf("trecho ambíguo deveria falhar, veio %v", err)
	}
	if _, err := m.toolEdit("pkg/a.go", "const X = 1", "const X = 42"); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(root, "pkg", "a.go"))
	if !strings.Contains(string(got), "const X = 42") {
		t.Fatalf("edição não aplicada: %s", got)
	}
	orig, err := os.ReadFile(filepath.Join(root, "data", "modificador", "fontes", "teste", "pkg", "a.go"))
	if err != nil || !strings.Contains(string(orig), "const X = 1") {
		t.Fatalf("backup do original ausente ou errado: %v %s", err, orig)
	}
	m.toolEdit("pkg/a.go", "const Y = 1", "const Y = 7")
	orig, _ = os.ReadFile(filepath.Join(root, "data", "modificador", "fontes", "teste", "pkg", "a.go"))
	if !strings.Contains(string(orig), "const X = 1") || !strings.Contains(string(orig), "const Y = 1") {
		t.Fatalf("backup foi sobrescrito: %s", orig)
	}
	if len(m.conv.Changed) != 1 || m.conv.Changed[0] != "pkg/a.go" {
		t.Fatalf("lista de alterados errada: %v", m.conv.Changed)
	}
}

func TestModifierLerEBuscar(t *testing.T) {
	m, _ := newTestModifier(t)
	out, err := m.toolRead("pkg/a.go", 3, 1)
	if err != nil || !strings.Contains(out, "const X = 1") || strings.Contains(out, "const Y") {
		t.Fatalf("leitura por faixa errada: %v\n%s", err, out)
	}
	out, err = m.toolSearch(`const Y`, ".", "*.go")
	if err != nil || !strings.Contains(out, "pkg/a.go:4:") {
		t.Fatalf("busca errada: %v\n%s", err, out)
	}
	if _, err := m.toolRead("cangaceiro", 0, 0); err != nil {
		t.Fatalf("binário de 3 bytes sem NUL é texto: %v", err)
	}
}
