package llm

import (
	"strings"
	"testing"
)

func asst(id, content string) Message {
	return Message{Role: "assistant", Content: content, ToolCalls: []ToolCall{{ID: id, Function: FunctionCall{Name: "bash", Arguments: strings.Repeat("x", 200)}}}}
}
func toolMsg(id, content string) Message {
	return Message{Role: "tool", ToolCallID: id, Name: "bash", Content: content}
}

// convoCheia monta uma conversa realista: system, tarefa, e várias rodadas
// assistant(tool_calls)→tool, terminando num texto final.
func convoCheia() []Message {
	big := strings.Repeat("a", 400) // ~104 tokens cada
	return []Message{
		{Role: "system", Content: "SISTEMA " + big},
		{Role: "user", Content: "TAREFA: hipótese X " + big},
		asst("A1", "penso "+big), toolMsg("A1", "res1 "+big),
		asst("A2", "penso "+big), toolMsg("A2", "res2 "+big),
		asst("A3", "penso "+big), toolMsg("A3", "res3 "+big),
		{Role: "user", Content: "aviso de orçamento " + big},
		{Role: "assistant", Content: "VEREDITO FINAL " + big},
	}
}

// validaPareamento garante que nenhuma mensagem "tool" fica órfã: todo
// ToolCallID de uma mensagem tool tem um assistant ANTERIOR no resultado que o
// declarou. É exatamente a invariante que a API exige (senão 400).
func validaPareamento(t *testing.T, ms []Message) {
	t.Helper()
	declarados := map[string]bool{}
	for _, m := range ms {
		if m.Role == "assistant" {
			for _, tc := range m.ToolCalls {
				declarados[tc.ID] = true
			}
		}
		if m.Role == "tool" {
			if !declarados[m.ToolCallID] {
				t.Fatalf("mensagem tool órfã: ToolCallID %q sem assistant anterior que a declare", m.ToolCallID)
			}
		}
	}
}

func TestTrimSemCorteQuandoCabe(t *testing.T) {
	ms := convoCheia()
	out := trimMessages(ms, 1_000_000)
	if len(out) != len(ms) {
		t.Fatalf("não deveria cortar quando cabe: %d != %d", len(out), len(ms))
	}
}

func TestTrimBudgetZeroOuNegativo(t *testing.T) {
	ms := convoCheia()
	if got := trimMessages(ms, 0); len(got) != len(ms) {
		t.Fatalf("budget 0 não deveria cortar")
	}
}

func TestTrimMantemSystemAncoraEMarcador(t *testing.T) {
	ms := convoCheia()
	out := trimMessages(ms, 400) // força cortar o meio
	if len(out) >= len(ms) {
		t.Fatalf("deveria ter cortado algo: %d", len(out))
	}
	if out[0].Role != "system" || !strings.HasPrefix(out[0].Content, "SISTEMA") {
		t.Fatalf("system deveria ser mantida no topo")
	}
	if out[1].Role != "user" || !strings.Contains(out[1].Content, "TAREFA") {
		t.Fatalf("a âncora (tarefa) deveria vir logo após a system; veio %q", out[1].Role)
	}
	marcador := false
	for _, m := range out {
		if strings.Contains(m.Content, "histórico anterior omitido") {
			marcador = true
		}
	}
	if !marcador {
		t.Fatalf("faltou o marcador de elisão")
	}
	// a mensagem mais recente (veredito) tem que estar presente
	if !strings.Contains(out[len(out)-1].Content, "VEREDITO FINAL") {
		t.Fatalf("a mensagem mais recente deveria ser mantida")
	}
	validaPareamento(t, out)
}

func TestTrimNaoDeixaToolOrfa(t *testing.T) {
	// Conversa terminando numa mensagem tool (caso comum: Chat é chamado logo
	// após uma rodada de ferramentas). O corte não pode começar o bloco recente
	// numa tool sem o assistant que a emitiu.
	big := strings.Repeat("b", 400)
	ms := []Message{
		{Role: "system", Content: "S " + big},
		{Role: "user", Content: "TAREFA " + big},
		asst("A1", big), toolMsg("A1", big),
		asst("A2", big), toolMsg("A2", big),
		asst("A3", big), toolMsg("A3", big),
	}
	out := trimMessages(ms, 500)
	validaPareamento(t, out)
	// o último item mantido tem que ser a última tool, e o item imediatamente
	// antes dela (ignorando o que veio antes) deve ser o assistant que a emitiu.
	last := out[len(out)-1]
	if last.Role != "tool" || last.ToolCallID != "A3" {
		t.Fatalf("a última mensagem deveria ser a tool A3; veio %q/%q", last.Role, last.ToolCallID)
	}
}

func TestTrimBudgetMinusculoMantemUltima(t *testing.T) {
	ms := convoCheia()
	out := trimMessages(ms, 1) // budget absurdo
	if len(out) == 0 {
		t.Fatalf("nunca deveria devolver vazio")
	}
	validaPareamento(t, out)
	// system sempre presente
	if out[0].Role != "system" {
		t.Fatalf("system deveria sobreviver mesmo com budget mínimo")
	}
}

func TestTrimToContextDesligadoSemContextK(t *testing.T) {
	c := &Client{ContextK: 0, MaxTokens: 4096}
	ms := convoCheia()
	if got := c.trimToContext(ms); len(got) != len(ms) {
		t.Fatalf("ContextK=0 não deveria cortar")
	}
}

func TestTrimToContextRespeitaReservaDeResposta(t *testing.T) {
	// ContextK pequeno + MaxTokens grande => piso de 4000 tokens de entrada.
	c := &Client{ContextK: 8, MaxTokens: 16384}
	ms := convoCheia()
	out := c.trimToContext(ms)
	validaPareamento(t, out)
	if out[0].Role != "system" {
		t.Fatalf("system deveria sobreviver")
	}
}
