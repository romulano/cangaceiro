// Package mcp expõe o Cangaceiro como um servidor MCP (Model Context Protocol)
// de ENGAJAMENTO, para você dirigir missões a partir do Claude Code (ou outro
// cliente MCP) sem abrir a UI.
//
// É um servidor MCP por STDIO (JSON-RPC 2.0, mensagens delimitadas por linha) e
// age como CLIENTE da API HTTP de uma instância do Cangaceiro em -serve: começa,
// lista, acompanha e cancela missões, e lê findings/facts/laudo. Assim o Claude
// Code lança `cangaceiro -mcp` como subprocesso e ganha ferramentas de missão.
//
// Só biblioteca padrão. Não embute o motor: tudo passa pela API da instância em
// -serve (onde vivem o escopo, o proxy/VPN, o shield, o broker e o RoE).
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const protocolVersion = "2024-11-05"

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  interface{}     `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type toolDef struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
	handler     func(args map[string]any) (string, error)
}

// Server é o servidor MCP de engajamento.
type Server struct {
	api   *apiClient
	tools []toolDef
	enc   *json.Encoder
}

// ServeEngagement roda o servidor MCP até in fechar (EOF) ou ctx cancelar,
// falando com a API do Cangaceiro em `base` (com token opcional).
func ServeEngagement(ctx context.Context, base, token string, in io.Reader, out io.Writer) error {
	s := &Server{
		api: &apiClient{base: strings.TrimRight(base, "/"), token: token, hc: &http.Client{Timeout: 30 * time.Second}},
		enc: json.NewEncoder(out),
	}
	s.registerTools()

	r := bufio.NewReader(in)
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line, err := r.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			s.handleLine(bytes.TrimSpace(line))
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

func (s *Server) handleLine(line []byte) {
	var req rpcRequest
	if err := json.Unmarshal(line, &req); err != nil {
		return // mensagem ilegível: ignora
	}
	switch req.Method {
	case "initialize":
		s.reply(req.ID, map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "cangaceiro", "version": "1"},
		})
	case "notifications/initialized", "notifications/cancelled":
		// notificações: sem resposta
	case "ping":
		s.reply(req.ID, map[string]any{})
	case "tools/list":
		s.reply(req.ID, map[string]any{"tools": s.tools})
	case "tools/call":
		s.handleToolCall(req)
	default:
		if len(req.ID) > 0 {
			s.replyErr(req.ID, -32601, "método não suportado: "+req.Method)
		}
	}
}

func (s *Server) handleToolCall(req rpcRequest) {
	var p struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	json.Unmarshal(req.Params, &p)
	for _, t := range s.tools {
		if t.Name == p.Name {
			text, err := t.handler(p.Arguments)
			if err != nil {
				s.reply(req.ID, map[string]any{
					"content": []map[string]any{{"type": "text", "text": "erro: " + err.Error()}},
					"isError": true,
				})
				return
			}
			s.reply(req.ID, map[string]any{
				"content": []map[string]any{{"type": "text", "text": text}},
			})
			return
		}
	}
	s.replyErr(req.ID, -32602, "ferramenta desconhecida: "+p.Name)
}

func (s *Server) reply(id json.RawMessage, result interface{}) {
	if len(id) == 0 {
		return
	}
	s.enc.Encode(rpcResponse{JSONRPC: "2.0", ID: id, Result: result})
}

func (s *Server) replyErr(id json.RawMessage, code int, msg string) {
	if len(id) == 0 {
		return
	}
	s.enc.Encode(rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: msg}})
}

// ---- cliente da API do Cangaceiro ----

type apiClient struct {
	base  string
	token string
	hc    *http.Client
}

func (a *apiClient) do(method, path string, body any) ([]byte, int, error) {
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, a.base+path, rdr)
	if err != nil {
		return nil, 0, err
	}
	if a.token != "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.hc.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return data, resp.StatusCode, nil
}

func (a *apiClient) get(path string) (string, error) {
	data, code, err := a.do("GET", path, nil)
	if err != nil {
		return "", err
	}
	if code >= 400 {
		return "", fmt.Errorf("API %s devolveu %d: %s", path, code, snippet(data))
	}
	return string(data), nil
}

// ---- ferramentas de engajamento ----

func (s *Server) registerTools() {
	s.tools = []toolDef{
		{
			Name:        "mission_list",
			Description: "Lista as missões/tarefas do Cangaceiro (id, nome, status, findings).",
			InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
			handler: func(map[string]any) (string, error) {
				return s.api.get("/api/tasks")
			},
		},
		{
			Name:        "mission_start",
			Description: "Inicia uma missão autônoma (planner→worker) com um objetivo e um escopo (lista de hosts/IPs/domínios autorizados). Pula a reescrita e já confirma. Devolve o id da tarefa.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"goal":{"type":"string","description":"Objetivo da missão."},"scope":{"type":"array","items":{"type":"string"},"description":"Alvos autorizados."}},"required":["goal"]}`),
			handler:     s.startMission,
		},
		{
			Name:        "mission_status",
			Description: "Status geral (ou de uma tarefa, via task) do Cangaceiro: se está rodando, contagem de findings/facts/assets.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"task":{"type":"string","description":"id da tarefa (opcional)."}}}`),
			handler: func(args map[string]any) (string, error) {
				return s.api.get("/api/status" + taskQuery(args))
			},
		},
		{
			Name:        "mission_note",
			Description: "Envia uma nota do operador para a missão em andamento (ou análise, se parada). É o canal para orientar/mandar algo ao agente.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"text":{"type":"string"},"task_id":{"type":"string"}},"required":["text"]}`),
			handler: func(args map[string]any) (string, error) {
				body := map[string]any{"text": str(args["text"])}
				if t := str(args["task_id"]); t != "" {
					body["task_id"] = t
				}
				data, code, err := s.api.do("POST", "/api/mission/note", body)
				if err != nil {
					return "", err
				}
				if code >= 400 {
					return "", fmt.Errorf("code %d: %s", code, snippet(data))
				}
				return string(data), nil
			},
		},
		{
			Name:        "mission_cancel",
			Description: "Cancela a missão em andamento.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
			handler: func(map[string]any) (string, error) {
				data, code, err := s.api.do("POST", "/api/mission/cancel", map[string]any{})
				if err != nil {
					return "", err
				}
				if code >= 400 {
					return "", fmt.Errorf("code %d: %s", code, snippet(data))
				}
				return string(data), nil
			},
		},
		{
			Name:        "findings",
			Description: "Lista os findings (vulnerabilidades confirmadas) — de uma tarefa, via task.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"task":{"type":"string"}}}`),
			handler: func(args map[string]any) (string, error) {
				return s.api.get("/api/findings" + taskQuery(args))
			},
		},
		{
			Name:        "facts",
			Description: "Lista os fatos observados — de uma tarefa, via task.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"task":{"type":"string"}}}`),
			handler: func(args map[string]any) (string, error) {
				return s.api.get("/api/facts" + taskQuery(args))
			},
		},
		{
			Name:        "mission_report",
			Description: "Laudo/transcrição determinística da missão em Markdown (ou html via format) — de uma tarefa, via task.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"task":{"type":"string"},"format":{"type":"string","description":"md (padrão) ou html"}}}`),
			handler: func(args map[string]any) (string, error) {
				format := str(args["format"])
				if format == "" {
					format = "md"
				}
				q := "/api/report?format=" + url.QueryEscape(format)
				if t := str(args["task"]); t != "" {
					q += "&task=" + url.QueryEscape(t)
				}
				return s.api.get(q)
			},
		},
	}
}

func (s *Server) startMission(args map[string]any) (string, error) {
	goal := str(args["goal"])
	if goal == "" {
		return "", fmt.Errorf("goal é obrigatório")
	}
	scope := strList(args["scope"])
	data, code, err := s.api.do("POST", "/api/mission", map[string]any{
		"goal": goal, "scope": scope, "skip_rewrite": true,
	})
	if err != nil {
		return "", err
	}
	if code >= 400 {
		return "", fmt.Errorf("falha ao criar missão (code %d): %s", code, snippet(data))
	}
	var created struct {
		Task string `json:"task"`
	}
	json.Unmarshal(data, &created)
	if created.Task == "" {
		return "", fmt.Errorf("a API não devolveu o id da tarefa")
	}
	if data, code, err := s.api.do("POST", "/api/tasks/confirm", map[string]any{"id": created.Task}); err != nil {
		return "", err
	} else if code >= 400 {
		return "", fmt.Errorf("missão criada (%s) mas falhou ao confirmar (code %d): %s", created.Task, code, snippet(data))
	}
	return fmt.Sprintf("missão iniciada: task %s. Acompanhe com mission_status task=%s e findings.", created.Task, created.Task), nil
}

func taskQuery(args map[string]any) string {
	if t := str(args["task"]); t != "" {
		return "?task=" + url.QueryEscape(t)
	}
	return ""
}

func str(v any) string {
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func strList(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		if s := str(v); s != "" {
			return []string{s}
		}
		return nil
	}
	var out []string
	for _, e := range arr {
		if s := str(e); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}
