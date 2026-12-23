package llm

import "fmt"

// Corte de contexto: honra o campo context_k do perfil (4.10). O histórico do
// worker só crescia e era reenviado a cada passo — a maior missão somou 82
// milhões de tokens de ENTRADA. Aqui o cliente corta o histórico mais antigo
// para caber na janela, PRESERVANDO o pareamento tool_calls→tool (sem isso a
// API responde 400) e mantendo as mensagens system e a tarefa como âncora.

// estTokens estima os tokens de uma mensagem (~4 caracteres por token, mais uma
// folga por mensagem). É uma aproximação monotônica — serve de teto, não de conta exata.
func estTokens(m Message) int {
	n := len(m.Content) + len(m.Name) + len(m.ToolCallID)
	for _, tc := range m.ToolCalls {
		n += len(tc.Function.Name) + len(tc.Function.Arguments) + 8
	}
	return n/4 + 4
}

func totalTokens(ms []Message) int {
	t := 0
	for _, m := range ms {
		t += estTokens(m)
	}
	return t
}

// markerCost é o custo estimado do marcador de elisão inserido no lugar do que
// foi cortado — contado no orçamento para o resultado não estourar.
const markerCost = 32

// trimToContext aplica o corte quando ContextK>0. O orçamento de ENTRADA é a
// janela menos a reserva para a resposta (MaxTokens) e uma margem; nunca abaixo
// de um piso, para não cortar o histórico a quase nada.
func (c *Client) trimToContext(messages []Message) []Message {
	if c.ContextK <= 0 {
		return messages
	}
	budget := c.ContextK*1000 - c.MaxTokens - 2000
	if budget < 4000 {
		budget = 4000
	}
	return trimMessages(messages, budget)
}

// trimMessages corta `messages` para caber em `budget` tokens estimados.
// Mantém: todas as mensagens system; a primeira mensagem do usuário (a
// tarefa/hipótese) como âncora; e o maior número de mensagens RECENTES que
// couber. O que sai no meio vira um único marcador. O início do bloco recente
// nunca é uma mensagem "tool" órfã — recua até incluir o assistente que a
// emitiu, para o pareamento tool_calls→tool não quebrar.
func trimMessages(messages []Message, budget int) []Message {
	if budget <= 0 || totalTokens(messages) <= budget {
		return messages
	}

	// Separa as mensagens system do início (sempre mantidas).
	var sys, conv []Message
	for _, m := range messages {
		if m.Role == "system" && len(conv) == 0 {
			sys = append(sys, m)
		} else {
			conv = append(conv, m)
		}
	}
	if len(conv) == 0 {
		return messages
	}

	// Âncora: a primeira mensagem do usuário (a tarefa), se houver.
	anchorLen := 0
	if conv[0].Role == "user" {
		anchorLen = 1
	}
	base := totalTokens(sys) + totalTokens(conv[:anchorLen])

	// Menor início s (>= anchorLen) cujo sufixo conv[s:] ainda cabe.
	s := anchorLen
	for s < len(conv) && base+markerCost+totalTokens(conv[s:]) > budget {
		s++
	}
	// Se nem a última mensagem sozinha coube, mantém ao menos ela.
	if s >= len(conv) {
		s = len(conv) - 1
	}
	// Recua enquanto o início for uma mensagem "tool" (órfã sem o assistente
	// que a emitiu), incluindo esse assistente — assim o pareamento se mantém.
	for s > anchorLen && conv[s].Role == "tool" {
		s--
	}

	dropped := s - anchorLen
	out := make([]Message, 0, len(sys)+anchorLen+1+(len(conv)-s))
	out = append(out, sys...)
	out = append(out, conv[:anchorLen]...)
	if dropped > 0 {
		out = append(out, Message{
			Role:    "user",
			Content: fmt.Sprintf("[histórico anterior omitido para caber no contexto (context_k): %d mensagens]", dropped),
		})
	}
	out = append(out, conv[s:]...)
	return out
}
