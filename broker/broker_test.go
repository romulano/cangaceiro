package broker

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func newTestBroker(t *testing.T) (*Broker, string, string) {
	t.Helper()
	root := t.TempDir()
	// go.mod para AllowGoInRoot passar
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	progs := filepath.Join(root, "programas")
	os.MkdirAll(progs, 0o755)
	exe := filepath.Join(root, "cangaceiro")
	os.WriteFile(exe, []byte("bin"), 0o755)
	audit := filepath.Join(root, "audit.jsonl")
	b, err := New(root, progs, exe, audit)
	if err != nil {
		t.Fatal(err)
	}
	return b, root, audit
}

func TestCompileProgramDirOK(t *testing.T) {
	b, _, _ := newTestBroker(t)
	dir, err := b.CompileProgramDir("portscan")
	if err != nil {
		t.Fatalf("esperava permitir portscan: %v", err)
	}
	if filepath.Base(dir) != "portscan" {
		t.Errorf("dir inesperado: %s", dir)
	}
}

func TestCompileProgramDirRejectsBadName(t *testing.T) {
	b, _, _ := newTestBroker(t)
	for _, bad := range []string{"../escapa", "/etc/passwd", "a/b", "nome com espaço", ""} {
		if _, err := b.CompileProgramDir(bad); err == nil {
			t.Errorf("devia recusar nome %q", bad)
		}
	}
}

func TestBinarySwapOnlyAuthorized(t *testing.T) {
	b, root, _ := newTestBroker(t)
	if err := b.AllowBinarySwap(filepath.Join(root, "cangaceiro")); err != nil {
		t.Errorf("devia permitir o binário autorizado: %v", err)
	}
	if err := b.AllowBinarySwap(filepath.Join(root, "outro")); err == nil {
		t.Error("devia recusar binário não autorizado")
	}
}

func TestRestartOnlyAuthorized(t *testing.T) {
	b, root, _ := newTestBroker(t)
	if err := b.AllowRestart(filepath.Join(root, "cangaceiro")); err != nil {
		t.Errorf("devia permitir reinício do binário autorizado: %v", err)
	}
	if err := b.AllowRestart("/bin/sh"); err == nil {
		t.Error("devia recusar reinício de outro executável")
	}
}

func TestAuditIsWritten(t *testing.T) {
	b, root, audit := newTestBroker(t)
	b.CompileProgramDir("portscan")
	b.AllowBinarySwap(filepath.Join(root, "cangaceiro"))
	b.AllowRestart("/bin/sh") // recusa, mas audita
	b.Close()

	f, err := os.Open(audit)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var ops []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var rec map[string]any
		if json.Unmarshal(sc.Bytes(), &rec) != nil {
			t.Fatalf("linha de auditoria inválida: %s", sc.Text())
		}
		ops = append(ops, rec["op"].(string))
	}
	if len(ops) < 3 {
		t.Fatalf("esperava >=3 registros de auditoria, veio %d: %v", len(ops), ops)
	}
}

func TestNilBrokerIsOpen(t *testing.T) {
	var b *Broker
	if _, err := b.CompileProgramDir("portscan"); err != nil {
		t.Errorf("broker nil devia ser permissivo: %v", err)
	}
	if err := b.AllowBinarySwap("/qualquer/coisa"); err != nil {
		t.Errorf("broker nil devia ser permissivo: %v", err)
	}
	b.Record("x", "y", true, "") // não pode entrar em pânico
}
