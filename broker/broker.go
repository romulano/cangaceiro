// Package broker é o PORTÃO das capacidades perigosas do Cangaceiro: compilar
// código, trocar o próprio binário e reiniciar o processo.
//
// Sem ele, qualquer caminho que a forja (forge_program), o program_run ou o
// Modificador tomem pode, em tese, compilar em qualquer diretório, sobrescrever
// um binário arbitrário "como se fosse" o Cangaceiro, ou reiniciar apontando
// para outro executável. O broker centraliza essas operações atrás de uma
// POLÍTICA com allowlist e registra TODAS num log de auditoria append-only:
//
//   - compilar SÓ dentro de programas/ (arsenal) ou da raiz do projeto;
//   - trocar/reiniciar SÓ o binário autorizado (ExePath);
//   - nenhuma dessas operações sem deixar rastro.
//
// É um broker IN-PROCESS: roda no mesmo processo e usuário do Cangaceiro, então
// não isola privilégio de SO (a ferramenta bash já executa como o usuário).
// O que ele entrega é contenção do RAIO DE EXPLOSÃO das capacidades dedicadas
// (forja e Modificador) e um rastro auditável de toda automodificação — um
// único ponto onde prender endurecimentos futuros (privsep real, seccomp).
package broker

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

var reProgName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)

// Broker aplica a política e escreve a auditoria. O zero-value não é utilizável;
// use New. Um *Broker nil é tolerado por todos os métodos (política aberta,
// sem auditoria) para que o código chamador funcione sem broker configurado.
type Broker struct {
	projectRoot string
	programsDir string
	exePath     string

	mu    sync.Mutex
	audit *os.File
}

// New monta o broker. Os três caminhos são resolvidos para absolutos (com
// symlinks). auditPath, se não vazio, é aberto para append; falha de abertura
// não é fatal (o broker segue sem persistir auditoria, só avisa no retorno).
func New(projectRoot, programsDir, exePath, auditPath string) (*Broker, error) {
	b := &Broker{
		projectRoot: absClean(projectRoot),
		programsDir: absClean(programsDir),
		exePath:     absClean(exePath),
	}
	if auditPath != "" {
		f, err := os.OpenFile(auditPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return b, fmt.Errorf("broker: não abri o log de auditoria %s: %w", auditPath, err)
		}
		b.audit = f
	}
	return b, nil
}

func absClean(p string) string {
	if p == "" {
		return ""
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	return abs
}

// Close fecha o log de auditoria.
func (b *Broker) Close() {
	if b == nil || b.audit == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.audit.Close()
	b.audit = nil
}

// Record grava uma linha de auditoria (NDJSON). Nunca entra em pânico.
func (b *Broker) Record(op, detail string, ok bool, errMsg string) {
	if b == nil || b.audit == nil {
		return
	}
	rec := map[string]any{
		"at":     time.Now().Format(time.RFC3339),
		"op":     op,
		"detail": detail,
		"ok":     ok,
	}
	if errMsg != "" {
		rec["error"] = errMsg
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.audit.Write(append(line, '\n'))
}

// within diz se target está dentro de (ou é) root. Ambos já devem ser absolutos.
func within(root, target string) bool {
	if root == "" {
		return false
	}
	target = absClean(target)
	if target == root {
		return true
	}
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// CompileProgramDir valida que compilar o programa de arsenal `name` é
// permitido e devolve o diretório absoluto onde isso deve acontecer
// (programas/<name>). Erra se o nome for inválido ou o destino escapar de
// programas/. Audita a decisão.
func (b *Broker) CompileProgramDir(name string) (string, error) {
	name = strings.TrimSpace(strings.ToLower(name))
	if !reProgName.MatchString(name) {
		err := fmt.Errorf("nome de programa inválido: %q", name)
		b.Record("compile_program", name, false, err.Error())
		return "", err
	}
	if b == nil || b.programsDir == "" {
		// sem política: devolve o join simples (comportamento legado)
		return filepath.Join(b.programsDirOr(), name), nil
	}
	dir := absClean(filepath.Join(b.programsDir, name))
	if !within(b.programsDir, dir) {
		err := fmt.Errorf("compilação recusada: %s escapa de %s", dir, b.programsDir)
		b.Record("compile_program", dir, false, err.Error())
		return "", err
	}
	b.Record("compile_program", dir, true, "")
	return dir, nil
}

func (b *Broker) programsDirOr() string {
	if b == nil {
		return "programas"
	}
	if b.programsDir != "" {
		return b.programsDir
	}
	return "programas"
}

// AllowGoInRoot valida uma execução de go (build/vet/test) na raiz do projeto.
// `kind` é só um rótulo para a auditoria. Audita.
func (b *Broker) AllowGoInRoot(kind string) error {
	if b == nil || b.projectRoot == "" {
		return nil
	}
	if _, err := os.Stat(filepath.Join(b.projectRoot, "go.mod")); err != nil {
		e := fmt.Errorf("raiz do projeto sem go.mod: %s", b.projectRoot)
		b.Record("go_"+kind, b.projectRoot, false, e.Error())
		return e
	}
	b.Record("go_"+kind, b.projectRoot, true, "")
	return nil
}

// AllowBinarySwap valida que `target` é EXATAMENTE o binário autorizado.
// Audita. Impede o Modificador de sobrescrever outro arquivo "como binário".
func (b *Broker) AllowBinarySwap(target string) error {
	if b == nil || b.exePath == "" {
		return nil
	}
	if absClean(target) != b.exePath {
		err := fmt.Errorf("troca de binário recusada: %s não é o binário autorizado (%s)", absClean(target), b.exePath)
		b.Record("binary_swap", target, false, err.Error())
		return err
	}
	b.Record("binary_swap", b.exePath, true, "")
	return nil
}

// AllowRestart valida que o reinício aponta para o binário autorizado. Audita.
func (b *Broker) AllowRestart(target string) error {
	if b == nil || b.exePath == "" {
		return nil
	}
	if absClean(target) != b.exePath {
		err := fmt.Errorf("reinício recusado: %s não é o binário autorizado (%s)", absClean(target), b.exePath)
		b.Record("restart", target, false, err.Error())
		return err
	}
	b.Record("restart", b.exePath, true, "")
	return nil
}

// ProjectRoot devolve a raiz autorizada (abs).
func (b *Broker) ProjectRoot() string {
	if b == nil {
		return ""
	}
	return b.projectRoot
}

// ExePath devolve o binário autorizado (abs).
func (b *Broker) ExePath() string {
	if b == nil {
		return ""
	}
	return b.exePath
}
