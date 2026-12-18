package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func safeJoin(base, rel string) (string, error) {
	clean := filepath.Clean(filepath.Join(base, rel))
	baseAbs, err := filepath.Abs(base)
	if err != nil {
		return "", err
	}
	if clean != baseAbs && !strings.HasPrefix(clean, baseAbs+string(os.PathSeparator)) {
		return "", fmt.Errorf("caminho fora do diretório de trabalho: %s", rel)
	}
	return clean, nil
}

type ReadFile struct{ WorkDir string }

func (t *ReadFile) Name() string { return "read_file" }
func (t *ReadFile) Description() string {
	return "Lê um arquivo de texto dentro do diretório de trabalho."
}
func (t *ReadFile) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"path":{"type":"string","description":"Caminho relativo ao diretório de trabalho."}},"required":["path"]}`)
}
func (t *ReadFile) Run(_ context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", err
	}
	p, err := safeJoin(t.WorkDir, a.Path)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	if len(b) > 128*1024 {
		return string(b[:128*1024]) + "\n…[truncado em 128 KiB]", nil
	}
	return string(b), nil
}

type WriteFile struct{ WorkDir string }

func (t *WriteFile) Name() string { return "write_file" }
func (t *WriteFile) Description() string {
	return "Escreve (ou sobrescreve) um arquivo de texto dentro do diretório de trabalho."
}
func (t *WriteFile) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"path":{"type":"string","description":"Caminho relativo ao diretório de trabalho."},"content":{"type":"string","description":"Conteúdo a gravar."}},"required":["path","content"]}`)
}
func (t *WriteFile) Run(_ context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", err
	}
	p, err := safeJoin(t.WorkDir, a.Path)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(p, []byte(a.Content), 0o644); err != nil {
		return "", err
	}
	return fmt.Sprintf("gravado: %s (%d bytes)", a.Path, len(a.Content)), nil
}
