package agent

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"cangaceiro/llm"
)

// capChatter captura as mensagens da última chamada e devolve uma resposta fixa.
type capChatter struct {
	reply   string
	err     error
	lastMsg []llm.Message
	calls   int
}

func (c *capChatter) Chat(_ context.Context, m []llm.Message, _ []llm.Tool) (llm.Message, string, error) {
	c.calls++
	c.lastMsg = m
	if c.err != nil {
		return llm.Message{}, "", c.err
	}
	return llm.Message{Role: "assistant", Content: c.reply}, "stop", nil
}

func bigHistory() []llm.Message {
	h := []llm.Message{{Role: "user", Content: "TAREFA: valide a hipótese X. " + strings.Repeat("ancora ", 50)}}
	for i := 0; i < 20; i++ {
		h = append(h, llm.Message{Role: "assistant", Content: fmt.Sprintf("passo %d ", i) + strings.Repeat("blá ", 400)})
		h = append(h, llm.Message{Role: "tool", Name: "bash", Content: fmt.Sprintf("saída %d ", i) + strings.Repeat("xyz ", 400)})
	}
	h = append(h, llm.Message{Role: "assistant", Content: "último passo recente " + strings.Repeat("fim ", 50)})
	return h
}

func TestMaybeCompactDesligado(t *testing.T) {
	a := &Agent{LLM: &capChatter{reply: "r"}, CompactK: 0}
	a.history = bigHistory()
	n := len(a.history)
	a.maybeCompact(context.Background())
	if len(a.history) != n {
		t.Fatalf("CompactK=0 não deveria mexer no histórico (%d → %d)", n, len(a.history))
	}
}

func TestMaybeCompactResume(t *testing.T) {
	c := &capChatter{reply: "RESUMO: testei A e B; token X segue válido. PRÓXIMO PASSO: baixar o pedido."}
	a := &Agent{LLM: c, CompactK: 2000}
	a.history = bigHistory()
	before := estTotal(a.history)
	a.maybeCompact(context.Background())
	if c.calls != 1 {
		t.Fatalf("esperava 1 chamada de resumo, veio %d", c.calls)
	}
	after := estTotal(a.history)
	if after >= before {
		t.Fatalf("resumo deveria reduzir o histórico: %d → %d", before, after)
	}
	// Âncora preservada (a tarefa original, primeira mensagem user).
	if !strings.HasPrefix(a.history[0].Content, "TAREFA:") {
		t.Errorf("âncora (tarefa) perdida: %q", truncate(a.history[0].Content, 40))
	}
	// O resumo entra marcado como DADO, não instrução, e carrega o texto do LLM.
	foundSummary := false
	for _, m := range a.history {
		if strings.Contains(m.Content, "RESUMO AUTOMÁTICO DO HISTÓRICO") && strings.Contains(m.Content, "PRÓXIMO PASSO") {
			foundSummary = true
		}
	}
	if !foundSummary {
		t.Error("não encontrei o bloco de resumo marcado como dado")
	}
	// O bloco recente não pode começar numa mensagem 'tool' órfã.
	for i := 1; i < len(a.history); i++ {
		if a.history[i-1].Role == "user" && strings.Contains(a.history[i-1].Content, "RESUMO AUTOMÁTICO") && a.history[i].Role == "tool" {
			t.Error("bloco recente começou em 'tool' órfã logo após o resumo")
		}
	}
}

func TestMaybeCompactUltimaMensagemGigante(t *testing.T) {
	// Regressão (compact.go): se a ÚLTIMA mensagem sozinha estoura o recentBudget,
	// o laço de orçamento saía com s == len(history) e o maybeCompact estourava o
	// índice ("index out of range") na verificação de 'tool' órfã logo abaixo.
	// Agora mantém ao menos a última mensagem no bloco recente e não entra em pânico.
	c := &capChatter{reply: "RESUMO: ok. PRÓXIMO PASSO: seguir."}
	a := &Agent{LLM: c, CompactK: 2000}
	h := []llm.Message{{Role: "user", Content: "TAREFA: valide X"}}
	for i := 0; i < 6; i++ {
		h = append(h, llm.Message{Role: "assistant", Content: fmt.Sprintf("passo %d %s", i, strings.Repeat("a ", 100))})
		h = append(h, llm.Message{Role: "tool", Name: "bash", Content: fmt.Sprintf("saida %d %s", i, strings.Repeat("b ", 100))})
	}
	// Última mensagem gigante: sozinha maior que recentBudget = max(CompactK/2, 2000).
	h = append(h, llm.Message{Role: "assistant", Content: "FINAL " + strings.Repeat("z", 12000)})
	a.history = h
	before := estTotal(a.history)
	a.maybeCompact(context.Background()) // não deve entrar em pânico
	after := estTotal(a.history)
	if after >= before {
		t.Fatalf("deveria compactar o miolo mesmo com última mensagem gigante: %d → %d", before, after)
	}
	// A última mensagem gigante é preservada como bloco recente (não descartada).
	if last := a.history[len(a.history)-1]; !strings.HasPrefix(last.Content, "FINAL ") {
		t.Errorf("última mensagem (recente) deveria ser preservada, veio: %q", truncate(last.Content, 30))
	}
}

func TestMaybeCompactFallback(t *testing.T) {
	c := &capChatter{err: fmt.Errorf("sem rede")}
	a := &Agent{LLM: c, CompactK: 2000}
	a.history = bigHistory()
	before := estTotal(a.history)
	a.maybeCompact(context.Background())
	after := estTotal(a.history)
	if after >= before {
		t.Fatalf("fallback determinístico deveria reduzir mesmo sem LLM: %d → %d", before, after)
	}
	found := false
	for _, m := range a.history {
		if strings.Contains(m.Content, "histórico anterior omitido") {
			found = true
		}
	}
	if !found {
		t.Error("fallback deveria inserir o marcador de omissão")
	}
}
