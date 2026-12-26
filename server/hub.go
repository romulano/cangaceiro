package server

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type hubMsg struct {
	Seq  int64
	Line string
}

type Hub struct {
	mu      sync.Mutex
	wmu     sync.Mutex
	subs    map[chan hubMsg]struct{}
	mirror  io.Writer
	recent  []hubMsg
	seq     int64
	logsDir string
	missF   *os.File
	missID  string
}

// SetLogsDir define onde os logs por missão são gravados (um arquivo por tarefa).
func (h *Hub) SetLogsDir(dir string) { h.logsDir = dir }

// OpenMissionLog abre (modo append) o log próprio da missão taskID e passa a espelhar
// nele TUDO que o hub escrever até CloseMissionLog. Cada missão tem seu arquivo —
// nada de log compartilhado entre missões. Devolve o caminho do arquivo.
func (h *Hub) OpenMissionLog(taskID string) string {
	if h == nil || strings.TrimSpace(taskID) == "" || h.logsDir == "" {
		return ""
	}
	if err := os.MkdirAll(h.logsDir, 0o755); err != nil {
		return ""
	}
	path := filepath.Join(h.logsDir, taskID+".log")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return ""
	}
	h.wmu.Lock()
	if h.missF != nil {
		h.missF.Close()
	}
	h.missF = f
	h.missID = taskID
	fmt.Fprintf(f, "\n===== missão %s · log iniciado %s =====\n", taskID, time.Now().Format(time.RFC3339))
	h.wmu.Unlock()
	return path
}

// CloseMissionLog encerra o log da missão corrente.
func (h *Hub) CloseMissionLog() {
	if h == nil {
		return
	}
	h.wmu.Lock()
	if h.missF != nil {
		fmt.Fprintf(h.missF, "===== missão %s · log encerrado %s =====\n", h.missID, time.Now().Format(time.RFC3339))
		h.missF.Close()
		h.missF = nil
		h.missID = ""
	}
	h.wmu.Unlock()
}

func NewHub(mirror io.Writer) *Hub {
	return &Hub{subs: map[chan hubMsg]struct{}{}, mirror: mirror}
}

func (h *Hub) Write(p []byte) (int, error) {
	h.wmu.Lock()
	defer h.wmu.Unlock()
	if h.mirror != nil {
		h.mirror.Write(p)
	}
	if h.missF != nil {
		h.missF.Write(p)
	}
	text := string(p)
	for _, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		h.broadcast(line)
	}
	return len(p), nil
}

func (h *Hub) WriteDetail(line string) {
	h.wmu.Lock()
	defer h.wmu.Unlock()
	h.broadcast(strings.ReplaceAll(line, "\n", " "))
}

func (h *Hub) broadcast(line string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seq++
	msg := hubMsg{Seq: h.seq, Line: line}
	h.recent = append(h.recent, msg)
	if len(h.recent) > 200 {
		h.recent = h.recent[len(h.recent)-200:]
	}
	for ch := range h.subs {
		select {
		case ch <- msg:
		default:
		}
	}
}

func (h *Hub) Subscribe() (chan hubMsg, []hubMsg) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ch := make(chan hubMsg, 256)
	h.subs[ch] = struct{}{}
	recent := make([]hubMsg, len(h.recent))
	copy(recent, h.recent)
	return ch, recent
}

func (h *Hub) Unsubscribe(ch chan hubMsg) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.subs[ch]; ok {
		delete(h.subs, ch)
		close(ch)
	}
}

// Seq devolve o último número de sequência emitido pelo hub.
func (h *Hub) Seq() int64 {
	if h == nil {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.seq
}

// MissionLog lê o log em disco da missão taskID e devolve as linhas da ÚLTIMA
// execução (a partir do último banner "log iniciado"), já sem os banners, junto
// do seq corrente do hub — que o cliente usa como marca d'água para não aplicar
// de novo, pelo stream ao vivo, o que acabou de reconstruir do log.
func (h *Hub) MissionLog(taskID string) ([]string, int64) {
	if h == nil {
		return nil, 0
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" || h.logsDir == "" {
		return nil, h.Seq()
	}
	// Anti path-traversal: o taskID é sempre um id simples (UUID/slug), nunca um
	// caminho. Rejeitar qualquer separador ou ".." impede ler arquivos fora de
	// logsDir via ?task=../../etc/passwd%00 e afins.
	if strings.ContainsAny(taskID, `/\`) || strings.Contains(taskID, "..") || strings.ContainsRune(taskID, 0) {
		return nil, h.Seq()
	}
	b, err := os.ReadFile(filepath.Join(h.logsDir, taskID+".log"))
	if err != nil {
		return nil, h.Seq()
	}
	all := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
	start := 0
	for i, ln := range all {
		if strings.Contains(ln, "===== missão") && strings.Contains(ln, "log iniciado") {
			start = i + 1
		}
	}
	out := make([]string, 0, len(all)-start)
	for _, ln := range all[start:] {
		if strings.HasPrefix(ln, "===== missão") {
			continue
		}
		out = append(out, ln)
	}
	return out, h.Seq()
}
