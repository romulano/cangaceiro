package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

type RepairChatter struct {
	Inner     Chatter
	Corrector Chatter
	Out       io.Writer
	Label     string
}

func (r *RepairChatter) Chat(ctx context.Context, messages []Message, tools []Tool) (Message, string, error) {
	msg, finish, err := r.Inner.Chat(ctx, messages, tools)
	if err != nil || r.Corrector == nil {
		return msg, finish, err
	}
	if !needsRepair(msg, tools) {
		return msg, finish, nil
	}
	fixed, changed := r.correct(ctx, msg, tools)
	if !changed {
		return msg, finish, nil
	}
	r.logf("corrigiu %d chamada(s) de função do modelo local", len(fixed.ToolCalls))
	return fixed, "tool_calls", nil
}

func (r *RepairChatter) logf(format string, a ...any) {
	if r.Out == nil {
		return
	}
	lbl := r.Label
	if lbl == "" {
		lbl = "corretor"
	}
	io.WriteString(r.Out, "  ⟳ ["+lbl+"] "+fmt.Sprintf(format, a...)+"\n")
}

func needsRepair(msg Message, tools []Tool) bool {
	idx := toolReq(tools)
	if len(idx) == 0 {
		return false
	}
	calls := msg.ToolCalls
	if len(calls) == 0 {
		if rec := ExtractToolCalls(msg.Content); len(rec) > 0 {
			calls = rec
		} else {
			return LooksLikeToolCallFence(msg.Content)
		}
	}
	for _, tc := range calls {
		if !callOK(tc, idx) {
			return true
		}
	}
	return false
}

func (r *RepairChatter) correct(ctx context.Context, msg Message, tools []Tool) (Message, bool) {
	user := "FERRAMENTAS DISPONÍVEIS (nome → schema dos argumentos):\n" + specDigest(tools) +
		"\nSAÍDA DO MODELO LOCAL (pode ter nome/campos/args errados, ou vir como texto):\n" +
		attemptText(msg)
	out, _, err := r.Corrector.Chat(ctx, []Message{
		{Role: "system", Content: correctorSystem},
		{Role: "user", Content: user},
	}, nil)
	if err != nil {
		return Message{}, false
	}
	raw := firstJSONBlock(out.Content)
	if raw == "" {
		return Message{}, false
	}
	var fin struct {
		Final bool `json:"final"`
	}
	if json.Unmarshal([]byte(raw), &fin) == nil && fin.Final && !strings.Contains(raw, "tool_calls") {
		return Message{}, false
	}
	calls := parseCalls(raw)
	if len(calls) == 0 {
		return Message{}, false
	}
	idx := toolReq(tools)
	exactName := toolNames(tools)
	var good []ToolCall
	for i, c := range calls {
		canon := canonTool(c.Function.Name)
		exact, known := exactName[canon]
		if !known {
			continue
		}
		c.Function.Name = exact
		c.ID = fmt.Sprintf("fix_%d", i)
		c.Type = "function"
		if callOK(c, idx) {
			good = append(good, c)
		}
	}
	if len(good) == 0 {
		return Message{}, false
	}
	return Message{Role: "assistant", ToolCalls: good}, true
}

const correctorSystem = "Você é um CORRETOR de chamadas de função para um modelo local fraco. " +
	"O modelo tentou usar uma ferramenta, mas pode ter errado o NOME (caixa/prefixo), os CAMPOS " +
	"(ex.: usou \"description\" onde o schema pede \"title\"/\"detail\") ou o FORMATO dos argumentos " +
	"(ex.: passou tudo numa string posicional em vez de objeto). Sua ÚNICA tarefa é reescrever " +
	"aquilo como chamada(s) de ferramenta VÁLIDA(S), batendo EXATAMENTE com os schemas dados " +
	"(nomes e campos obrigatórios). Você pode renomear/remapear campos existentes e resumir um " +
	"texto num campo curto quando o schema exigir (ex.: derivar um \"title\" curto a partir do " +
	"detalhe), mas NÃO invente ferramentas, alvos, portas, valores ou achados que não estejam na " +
	"saída do modelo. Não execute nada; só reescreva.\n\n" +
	"Responda SOMENTE com JSON, sem comentários nem cercas de código:\n" +
	"- Se houver chamada(s): {\"tool_calls\":[{\"name\":\"<nome exato>\",\"arguments\":{...}}]}\n" +
	"- Se a saída NÃO for tentativa de ferramenta (é resposta final em texto): {\"final\":true}"

func toolReq(tools []Tool) map[string][]string {
	out := make(map[string][]string, len(tools))
	for _, t := range tools {
		var sch struct {
			Required []string `json:"required"`
		}
		_ = json.Unmarshal(t.Function.Parameters, &sch)
		out[canonTool(t.Function.Name)] = sch.Required
	}
	return out
}

func toolNames(tools []Tool) map[string]string {
	out := make(map[string]string, len(tools))
	for _, t := range tools {
		out[canonTool(t.Function.Name)] = t.Function.Name
	}
	return out
}

func canonTool(s string) string {
	k := strings.ToLower(strings.TrimSpace(s))
	if i := strings.LastIndex(k, "."); i >= 0 {
		k = k[i+1:]
	}
	return k
}

func callOK(tc ToolCall, idx map[string][]string) bool {
	req, known := idx[canonTool(tc.Function.Name)]
	if !known {
		return false
	}
	args := strings.TrimSpace(tc.Function.Arguments)
	if args == "" || args == "null" {
		args = "{}"
	}
	var m map[string]json.RawMessage
	if json.Unmarshal([]byte(args), &m) != nil {
		return false
	}
	for _, k := range req {
		v, ok := m[k]
		if !ok || isEmptyJSON(v) {
			return false
		}
	}
	return true
}

func isEmptyJSON(v json.RawMessage) bool {
	s := strings.TrimSpace(string(v))
	switch s {
	case "", "null", `""`, "[]", "{}":
		return true
	}
	return false
}

func attemptText(msg Message) string {
	var b strings.Builder
	if c := strings.TrimSpace(msg.Content); c != "" {
		b.WriteString(c)
	}
	for _, tc := range msg.ToolCalls {
		b.WriteString("\n[tool_call] name=")
		b.WriteString(tc.Function.Name)
		b.WriteString(" arguments=")
		b.WriteString(tc.Function.Arguments)
	}
	return strings.TrimSpace(b.String())
}

func specDigest(tools []Tool) string {
	var b strings.Builder
	for _, t := range tools {
		b.WriteString("- ")
		b.WriteString(t.Function.Name)
		b.WriteString("\n  args: ")
		b.WriteString(truncRepair(compactJSON(t.Function.Parameters), 700))
		b.WriteString("\n")
		if b.Len() > 8192 {
			b.WriteString("- …(demais ferramentas omitidas)\n")
			break
		}
	}
	return b.String()
}

func compactJSON(raw json.RawMessage) string {
	if len(raw) == 0 {
		return "{}"
	}
	var out bytes.Buffer
	if err := json.Compact(&out, raw); err != nil {
		return string(raw)
	}
	return out.String()
}

func truncRepair(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
