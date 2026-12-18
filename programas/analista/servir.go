package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type PedidoGate struct {
	ID      string          `json:"id"`
	Gate    string          `json:"gate"`
	Payload json.RawMessage `json:"payload"`
}

type RespostaGate struct {
	ID       string    `json:"id"`
	OK       bool      `json:"ok"`
	Decisoes []Decisao `json:"decisoes,omitempty"`
	Nota     string    `json:"nota,omitempty"`
	Err      string    `json:"err,omitempty"`
}

type Servidor struct {
	a     *Analista
	saida *Saida
	mu    sync.Mutex
	n     int
}

func Servir(ctx context.Context, a *Analista, saida *Saida, caminho string) error {
	if caminho == "" {
		return fmt.Errorf("servir exige -sock <caminho>")
	}
	if err := os.MkdirAll(filepath.Dir(caminho), 0o700); err != nil {
		return fmt.Errorf("criando diretório do socket: %w", err)
	}
	_ = os.Remove(caminho)

	l, err := net.Listen("unix", caminho)
	if err != nil {
		return fmt.Errorf("abrindo socket %s: %w", caminho, err)
	}
	defer func() {
		_ = l.Close()
		_ = os.Remove(caminho)
	}()
	if err := os.Chmod(caminho, 0o600); err != nil {
		return fmt.Errorf("permissão do socket: %w", err)
	}
	saida.Log(fmt.Sprintf("auditor no ar em %s — gates: %s", caminho, gatesDisponiveis()), "info")

	s := &Servidor{a: a, saida: saida}
	go func() {
		<-ctx.Done()
		_ = l.Close()
	}()

	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				saida.Log(fmt.Sprintf("auditor encerrado após %d auditoria(s)", s.n), "info")
				return nil
			}
			return err
		}
		go s.atender(ctx, c)
	}
}

func (s *Servidor) atender(ctx context.Context, c net.Conn) {
	defer c.Close()
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	enc := json.NewEncoder(c)

	for sc.Scan() {
		var p PedidoGate
		if err := json.Unmarshal(sc.Bytes(), &p); err != nil {
			_ = enc.Encode(RespostaGate{OK: false, Err: "pedido ilegível: " + err.Error()})
			continue
		}
		_ = enc.Encode(s.responder(ctx, p))
	}
}

func (s *Servidor) responder(ctx context.Context, p PedidoGate) RespostaGate {
	if !GateConhecido(p.Gate) {
		return RespostaGate{ID: p.ID, OK: false, Err: "gate desconhecido: " + p.Gate}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++

	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()

	au, err := s.a.Auditar(ctx, p.Gate, string(p.Payload))
	if err != nil {
		s.saida.Log(fmt.Sprintf("auditoria %s falhou: %v", p.Gate, err), "aviso")
		return RespostaGate{ID: p.ID, OK: false, Err: err.Error()}
	}
	return RespostaGate{ID: p.ID, OK: true, Decisoes: au.Decisoes, Nota: au.Nota}
}

func gatesDisponiveis() string {
	gs := make([]string, 0, len(vocabulario))
	for g := range vocabulario {
		gs = append(gs, g)
	}
	sort.Strings(gs)
	return strings.Join(gs, " ")
}
