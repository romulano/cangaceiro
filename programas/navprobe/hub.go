package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const hubPadrao = "bridge/hub.js"

type Hub struct {
	ws      *wsConn
	timeout time.Duration

	mu      sync.Mutex
	seq     int
	pend    map[int]chan resposta
	fechado bool
	erro    error
}

type resposta struct {
	ok     bool
	result json.RawMessage
	err    string
}

type msgEntrada struct {
	Type   string          `json:"type"`
	ID     int             `json:"id"`
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result"`
	Error  string          `json:"error"`
	Role   string          `json:"role"`
}

func ConectarHub(addr, token, hubPath string, timeout time.Duration) (*Hub, error) {
	ws, err := wsDial(addr, 3*time.Second)
	if err != nil {
		if hubPath == "" {
			return nil, fmt.Errorf("hub do bridge não responde em %s: %w", addr, err)
		}
		if err2 := subirHub(hubPath, addr); err2 != nil {
			return nil, fmt.Errorf("hub do bridge não responde em %s (%v) e não foi possível subi-lo: %w", addr, err, err2)
		}
		for i := 0; i < 40; i++ {
			time.Sleep(250 * time.Millisecond)
			if ws, err = wsDial(addr, 3*time.Second); err == nil {
				break
			}
		}
		if err != nil {
			return nil, fmt.Errorf("hub subiu mas não aceitou conexão em %s: %w", addr, err)
		}
	}

	h := &Hub{ws: ws, timeout: timeout, pend: map[int]chan resposta{}}

	hello := map[string]any{"type": "hello", "role": "mcp"}
	if token != "" {
		hello["token"] = token
	}
	b, _ := json.Marshal(hello)
	if err := ws.WriteText(b); err != nil {
		ws.Close()
		return nil, err
	}

	raw, err := ws.ReadMessage()
	if err != nil {
		ws.Close()
		return nil, fmt.Errorf("hub fechou a conexão antes do welcome: %w", err)
	}
	var m msgEntrada
	if err := json.Unmarshal(raw, &m); err != nil {
		ws.Close()
		return nil, fmt.Errorf("resposta ilegível do hub: %w", err)
	}
	if m.Type != "welcome" {
		ws.Close()
		if m.Error == "unauthorized" {
			return nil, errors.New("hub recusou o token. Veja o valor com `npm run token` na pasta bridge/ " +
				"e passe em -token (ou BRIDGE_TOKEN); é o mesmo que está no popup da extensão")
		}
		return nil, fmt.Errorf("handshake recusado pelo hub: %s", string(raw))
	}

	go h.ler()
	return h, nil
}

func subirHub(hubPath, addr string) error {
	if _, err := os.Stat(hubPath); err != nil {
		return fmt.Errorf("hub.js não encontrado em %s (use -hub ou BRIDGE_HUB)", hubPath)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		return fmt.Errorf("node não está no PATH: %w", err)
	}
	porta := portaDe(addr)
	log := filepath.Join(os.TempDir(), fmt.Sprintf("llm-browser-bridge-%s.log", porta))
	f, err := os.OpenFile(log, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()

	cmd := exec.Command(node, hubPath)
	cmd.Env = append(os.Environ(), "BRIDGE_PORT="+porta)
	cmd.Stdout, cmd.Stderr = f, f
	cmd.Stdin = nil
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

func (h *Hub) ler() {
	for {
		raw, err := h.ws.ReadMessage()
		if err != nil {
			h.encerrar(err)
			return
		}
		var m msgEntrada
		if err := json.Unmarshal(raw, &m); err != nil || m.Type != "res" {
			continue
		}
		h.mu.Lock()
		ch, ok := h.pend[m.ID]
		delete(h.pend, m.ID)
		h.mu.Unlock()
		if ok {
			ch <- resposta{ok: m.OK, result: m.Result, err: m.Error}
		}
	}
}

func (h *Hub) encerrar(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fechado {
		return
	}
	h.fechado, h.erro = true, err
	for id, ch := range h.pend {
		ch <- resposta{err: "conexão com o hub caiu: " + err.Error()}
		delete(h.pend, id)
	}
}

func (h *Hub) Chamar(metodo string, params map[string]any, timeout time.Duration) (json.RawMessage, error) {
	if timeout <= 0 {
		timeout = h.timeout
	}
	if params == nil {
		params = map[string]any{}
	}

	h.mu.Lock()
	if h.fechado {
		err := h.erro
		h.mu.Unlock()
		return nil, fmt.Errorf("hub indisponível: %w", err)
	}
	h.seq++
	id := h.seq
	ch := make(chan resposta, 1)
	h.pend[id] = ch
	h.mu.Unlock()

	b, err := json.Marshal(map[string]any{"type": "cmd", "id": id, "method": metodo, "params": params})
	if err != nil {
		return nil, err
	}
	if err := h.ws.WriteText(b); err != nil {
		h.mu.Lock()
		delete(h.pend, id)
		h.mu.Unlock()
		return nil, err
	}

	select {
	case r := <-ch:
		if !r.ok {
			if r.err == "" {
				r.err = "falha sem mensagem"
			}
			return nil, fmt.Errorf("%s: %s", metodo, r.err)
		}
		return r.result, nil
	case <-time.After(timeout):
		h.mu.Lock()
		delete(h.pend, id)
		h.mu.Unlock()
		return nil, fmt.Errorf("%s: tempo esgotado (%s)", metodo, timeout)
	}
}

func (h *Hub) ChamarEm(metodo string, params map[string]any, timeout time.Duration, dest any) error {
	raw, err := h.Chamar(metodo, params, timeout)
	if err != nil {
		return err
	}
	if dest == nil || len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	return json.Unmarshal(raw, dest)
}

func (h *Hub) Fechar() { h.ws.Close() }

func portaDe(addr string) string {
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		if _, err := strconv.Atoi(addr[i+1:]); err == nil {
			return addr[i+1:]
		}
	}
	return "8777"
}
