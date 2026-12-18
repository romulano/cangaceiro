package llm

import (
	"context"
	"encoding/json"
	"testing"
)

type stubChat struct {
	msg    Message
	finish string
	calls  int
}

func (s *stubChat) Chat(_ context.Context, _ []Message, _ []Tool) (Message, string, error) {
	s.calls++
	return s.msg, s.finish, nil
}

func repairTools() []Tool {
	return []Tool{
		{Type: "function", Function: FunctionDef{
			Name:       "record_finding",
			Parameters: json.RawMessage(`{"type":"object","properties":{"title":{"type":"string"},"detail":{"type":"string"},"severity":{"type":"string"}},"required":["title","detail"]}`),
		}},
		{Type: "function", Function: FunctionDef{
			Name:       "browser",
			Parameters: json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}`),
		}},
	}
}

func call(name, args string) ToolCall {
	return ToolCall{ID: "x", Type: "function", Function: FunctionCall{Name: name, Arguments: args}}
}

func TestNeedsRepair(t *testing.T) {
	tools := repairTools()
	cases := []struct {
		name string
		msg  Message
		want bool
	}{
		{"campos trocados (description em vez de title/detail)",
			Message{ToolCalls: []ToolCall{call("record_finding", `{"description":"XXE no /import"}`)}}, true},
		{"chamada válida", Message{ToolCalls: []ToolCall{call("record_finding", `{"title":"XXE","detail":"no /import"}`)}}, false},
		{"nome com caixa errada mas canônico conhecido",
			Message{ToolCalls: []ToolCall{call("Browser", `{"url":"http://a"}`)}}, false},
		{"ferramenta inexistente", Message{ToolCalls: []ToolCall{call("frobnicate", `{}`)}}, true},
		{"args posicional (string, não objeto)",
			Message{ToolCalls: []ToolCall{call("browser", `"http://a"`)}}, true},
		{"prosa pura (resposta final)", Message{Content: "A hipótese foi refutada. Severidade: baixa."}, false},
		{"bloco de tool_call malformado no texto",
			Message{Content: "```tool_calls\n{\"name\":\"record_finding\",\"arguments\":"}, true},
		{"obrigatório presente mas vazio",
			Message{ToolCalls: []ToolCall{call("record_finding", `{"title":"","detail":"x"}`)}}, true},
	}
	for _, c := range cases {
		if got := needsRepair(c.msg, tools); got != c.want {
			t.Errorf("%s: needsRepair=%v, quer %v", c.name, got, c.want)
		}
	}
}

func TestRepairChatterCorrige(t *testing.T) {
	tools := repairTools()
	inner := &stubChat{msg: Message{Role: "assistant", ToolCalls: []ToolCall{
		call("record_finding", `{"description":"XXE em admin.orbita.hc/import permite ler arquivos"}`),
	}}}
	fixer := &stubChat{msg: Message{Role: "assistant", Content: `{"tool_calls":[{"name":"record_finding","arguments":{"title":"XXE em /import","detail":"XXE em admin.orbita.hc/import permite ler arquivos","severity":"high"}}]}`}}
	rc := &RepairChatter{Inner: inner, Corrector: fixer}

	msg, finish, err := rc.Chat(context.Background(), nil, tools)
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if finish != "tool_calls" {
		t.Fatalf("finish=%q, quer tool_calls", finish)
	}
	if len(msg.ToolCalls) != 1 {
		t.Fatalf("esperava 1 chamada, veio %d", len(msg.ToolCalls))
	}
	tc := msg.ToolCalls[0]
	if tc.Function.Name != "record_finding" {
		t.Errorf("nome=%q", tc.Function.Name)
	}
	if !callOK(tc, toolReq(tools)) {
		t.Errorf("chamada corrigida ainda inválida: %s", tc.Function.Arguments)
	}
	if fixer.calls != 1 {
		t.Errorf("corretor chamado %d vezes, quer 1", fixer.calls)
	}
}

func TestRepairChatterPassaLimpo(t *testing.T) {
	tools := repairTools()
	inner := &stubChat{msg: Message{Role: "assistant", ToolCalls: []ToolCall{
		call("record_finding", `{"title":"XXE","detail":"no /import"}`),
	}}}
	fixer := &stubChat{msg: Message{Content: `{"final":true}`}}
	rc := &RepairChatter{Inner: inner, Corrector: fixer}

	msg, _, err := rc.Chat(context.Background(), nil, tools)
	if err != nil {
		t.Fatalf("erro: %v", err)
	}
	if fixer.calls != 0 {
		t.Errorf("corretor NÃO devia ser chamado numa chamada já válida (chamado %d×)", fixer.calls)
	}
	if len(msg.ToolCalls) != 1 || msg.ToolCalls[0].Function.Name != "record_finding" {
		t.Errorf("mensagem válida foi alterada: %+v", msg.ToolCalls)
	}
}

func TestRepairChatterProsaFinalPassa(t *testing.T) {
	tools := repairTools()
	inner := &stubChat{msg: Message{Role: "assistant", Content: "Missão concluída: 2 flags capturadas."}}
	fixer := &stubChat{msg: Message{Content: `{"tool_calls":[{"name":"browser","arguments":{"url":"http://x"}}]}`}}
	rc := &RepairChatter{Inner: inner, Corrector: fixer}

	msg, _, err := rc.Chat(context.Background(), nil, tools)
	if err != nil {
		t.Fatalf("erro: %v", err)
	}
	if fixer.calls != 0 {
		t.Errorf("corretor NÃO devia agir em prosa pura (chamado %d×)", fixer.calls)
	}
	if len(msg.ToolCalls) != 0 || msg.Content == "" {
		t.Errorf("resposta final foi adulterada: %+v", msg)
	}
}
