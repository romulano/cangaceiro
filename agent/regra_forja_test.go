package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"cangaceiro/guard"
	"cangaceiro/llm"
	"cangaceiro/tool"
)

// scriptChatter devolve uma sequência roteirizada de respostas do "LLM", uma por
// chamada de Chat. Esgotada a lista, encerra com um texto final sem tool_calls.
type scriptChatter struct {
	steps []llm.Message
	i     int
}

func (c *scriptChatter) Chat(_ context.Context, _ []llm.Message, _ []llm.Tool) (llm.Message, string, error) {
	if c.i >= len(c.steps) {
		return llm.Message{Role: "assistant", Content: "FIM"}, "stop", nil
	}
	m := c.steps[c.i]
	c.i++
	return m, "stop", nil
}

func callMsg(name, args string) llm.Message {
	return llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{{
		ID: name + "-id", Type: "function",
		Function: llm.FunctionCall{Name: name, Arguments: args},
	}}}
}

// spyTool registra quantas vezes rodou e com quais argumentos.
type spyTool struct {
	name string
	runs int
	last string
	ret  string
}

func (s *spyTool) Name() string            { return s.name }
func (s *spyTool) Description() string     { return s.name }
func (s *spyTool) Schema() json.RawMessage { return json.RawMessage(`{"type":"object"}`) }
func (s *spyTool) Run(_ context.Context, a json.RawMessage) (string, error) {
	s.runs++
	s.last = string(a)
	if s.ret != "" {
		return s.ret, nil
	}
	return "ok:" + s.name, nil
}

func newTestAgent(llmc llm.Chatter, tools ...tool.Tool) *Agent {
	reg := tool.NewRegistry()
	for _, t := range tools {
		reg.Add(t)
	}
	return &Agent{
		LLM:      llmc,
		Tools:    reg,
		Guard:    &guard.Guard{AutoApprove: true},
		MaxSteps: 50,
	}
}

// Depois da forja, qualquer ferramenta que não seja o program_run do programa
// forjado é BLOQUEADA até ele rodar.
func TestRegraForjaBloqueiaOutraFerramenta(t *testing.T) {
	forge := &spyTool{name: "forge_program", ret: `programa "meuprog" criado e COMPILADO`}
	prun := &spyTool{name: "program_run"}
	rec := &spyTool{name: "record_finding"}

	llmc := &scriptChatter{steps: []llm.Message{
		callMsg("forge_program", `{"name":"MeuProg","purpose":"x"}`), // cria a obrigação (nome em maiúsculas de propósito)
		callMsg("record_finding", `{"nota":"achei"}`),                // deve ser BLOQUEADO
		callMsg("program_run", `{"name":"meuprog","args":"-h"}`),     // cumpre a obrigação
		callMsg("record_finding", `{"nota":"achei"}`),                // agora liberado
	}}
	a := newTestAgent(llmc, forge, prun, rec)

	out, err := a.Run(context.Background(), "TAREFA")
	if err != nil {
		t.Fatalf("Run devolveu erro: %v", err)
	}
	if forge.runs != 1 {
		t.Errorf("forge_program deveria rodar 1x, rodou %d", forge.runs)
	}
	if prun.runs != 1 {
		t.Errorf("program_run deveria rodar 1x, rodou %d", prun.runs)
	}
	if rec.runs != 1 {
		t.Errorf("record_finding deveria rodar só DEPOIS do program_run (1x), rodou %d", rec.runs)
	}
	if a.pendingProgram != "" {
		t.Errorf("a obrigação deveria estar cumprida (vazia), está %q", a.pendingProgram)
	}
	if !strings.Contains(out, "FIM") {
		t.Errorf("esperava resposta final FIM, veio %q", out)
	}
}

// O agente não pode concluir (resposta final sem tool_calls) enquanto não usar o
// programa forjado: o laço o empurra de volta para o program_run.
func TestRegraForjaBloqueiaConclusao(t *testing.T) {
	forge := &spyTool{name: "forge_program", ret: `compilado`}
	prun := &spyTool{name: "program_run"}

	llmc := &scriptChatter{steps: []llm.Message{
		callMsg("forge_program", `{"name":"scan","purpose":"x"}`),
		{Role: "assistant", Content: "Pronto, concluí a missão."}, // tenta encerrar sem usar — deve ser rejeitado
		callMsg("program_run", `{"name":"scan"}`),                 // cumpre
	}}
	a := newTestAgent(llmc, forge, prun)

	out, err := a.Run(context.Background(), "TAREFA")
	if err != nil {
		t.Fatalf("Run devolveu erro: %v", err)
	}
	if prun.runs != 1 {
		t.Errorf("program_run deveria ter rodado (1x), rodou %d", prun.runs)
	}
	if a.obligationNudges == 0 {
		t.Errorf("esperava ao menos um empurrão (nudge) por tentar concluir sem usar o forjado")
	}
	if a.pendingProgram != "" {
		t.Errorf("obrigação deveria estar cumprida, está %q", a.pendingProgram)
	}
	if !strings.Contains(out, "FIM") {
		t.Errorf("esperava FIM após cumprir, veio %q", out)
	}
}

// Forja que FALHA (erro) não cria obrigação nenhuma.
func TestForjaQueFalhaNaoObriga(t *testing.T) {
	forge := &spyToolErr{name: "forge_program"}
	rec := &spyTool{name: "record_finding"}
	llmc := &scriptChatter{steps: []llm.Message{
		callMsg("forge_program", `{"name":"ruim","purpose":"x"}`),
		callMsg("record_finding", `{"nota":"segue"}`),
	}}
	a := newTestAgent(llmc, forge, rec)
	if _, err := a.Run(context.Background(), "TAREFA"); err != nil {
		t.Fatalf("Run devolveu erro: %v", err)
	}
	if a.pendingProgram != "" {
		t.Errorf("forja com erro não deveria criar obrigação, veio %q", a.pendingProgram)
	}
	if rec.runs != 1 {
		t.Errorf("record_finding deveria rodar normalmente após forja falha, rodou %d", rec.runs)
	}
}

// Forja IGNORADA (recusa informativa: já existe equivalente no arsenal) NÃO
// cria obrigação e NÃO bloqueia a próxima ferramenta — o worker recebe a
// mensagem (que traz o comando pronto) e segue. Regressão do bug em que a
// recusa armava uma obrigação fantasma a um programa inexistente.
func TestForjaIgnoradaNaoObriga(t *testing.T) {
	forge := &spyToolIgnora{name: "forge_program", msg: `não forjei "x": o arsenal JÁ TEM "y" para isso — rode program_run name="y" args="-h"`}
	rec := &spyTool{name: "record_finding"}
	llmc := &scriptChatter{steps: []llm.Message{
		callMsg("forge_program", `{"name":"x","purpose":"p"}`),
		callMsg("record_finding", `{"nota":"segue"}`), // NÃO pode ser bloqueado
	}}
	a := newTestAgent(llmc, forge, rec)
	if _, err := a.Run(context.Background(), "TAREFA"); err != nil {
		t.Fatalf("Run devolveu erro: %v", err)
	}
	if a.pendingProgram != "" {
		t.Errorf("recusa da forja não deveria criar obrigação, veio %q", a.pendingProgram)
	}
	if rec.runs != 1 {
		t.Errorf("record_finding deveria rodar normalmente após a recusa (1x), rodou %d", rec.runs)
	}
}

type spyToolIgnora struct {
	name string
	msg  string
	runs int
}

func (s *spyToolIgnora) Name() string            { return s.name }
func (s *spyToolIgnora) Description() string     { return s.name }
func (s *spyToolIgnora) Schema() json.RawMessage { return json.RawMessage(`{"type":"object"}`) }
func (s *spyToolIgnora) Run(context.Context, json.RawMessage) (string, error) {
	s.runs++
	return "", &tool.ForjaIgnorada{Msg: s.msg}
}

type spyToolErr struct {
	name string
	runs int
}

func (s *spyToolErr) Name() string            { return s.name }
func (s *spyToolErr) Description() string     { return s.name }
func (s *spyToolErr) Schema() json.RawMessage { return json.RawMessage(`{"type":"object"}`) }
func (s *spyToolErr) Run(context.Context, json.RawMessage) (string, error) {
	s.runs++
	return "", context.Canceled // qualquer erro
}
