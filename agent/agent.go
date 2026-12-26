package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"cangaceiro/guard"
	"cangaceiro/llm"
	"cangaceiro/shield"
	"cangaceiro/tool"
)

type Agent struct {
	LLM      llm.Chatter
	Tools    *tool.Registry
	Guard    *guard.Guard
	System   string
	MaxSteps int
	Out      io.Writer
	Tag      string
	// Shield embrulha e higieniza a saída influenciável pelo alvo antes de
	// ela virar mensagem para o LLM (anti prompt-injection). nil = desligado.
	Shield *shield.Shield
	// CompactK: limiar (tokens estimados) acima do qual o histórico é RESUMIDO
	// por uma chamada ao LLM antes do próximo passo (4.10). 0 = desligado.
	CompactK int

	history     []llm.Message
	badToolJSON int
	// pendingProgram: REGRA RÍGIDA — nome do programa que a forja acabou de criar
	// nesta missão e que o agente ainda PRECISA usar (program_run) antes de chamar
	// qualquer outra ferramenta ou concluir. "" = sem obrigação pendente.
	pendingProgram   string
	obligationNudges int
}

const maxBadToolJSON = 3

// maxObligationNudges limita quantas vezes, por turno, insistimos para o agente
// usar o programa forjado quando ele tenta concluir sem usá-lo. O teto de passos
// já é um segundo freio; isto evita queimar o orçamento só com avisos.
const maxObligationNudges = 3

const obligationFinalMsg = "REGRA RÍGIDA DA MISSÃO: você mandou a forja criar o programa %q, que está " +
	"compilado e pronto, mas ainda NÃO o usou. Não conclua sem antes rodá-lo: chame program_run name=%q " +
	"agora (com os argumentos do teste decisivo) e só então siga."

const reemitToolMsg = "O seu último bloco de tool_calls tinha JSON inválido e NÃO pôde ser " +
	"executado (nada rodou). Reenvie APENAS as chamadas de ferramenta, como JSON bem-formado. " +
	"Para comandos shell que carregam aspas ou JSON no corpo (ex.: curl -d), NÃO use escape " +
	"aninhado: prefira um heredoc (sh -c \"cat <<'EOF' > /tmp/x ... EOF\") ou base64 para montar " +
	"o payload. Não inclua texto fora das chamadas."

const lastCallMsg = "⚠ ORÇAMENTO DE PASSOS NO FIM. Pare de abrir frentes novas: conclua AGORA o teste " +
	"decisivo em andamento, registre o que já tem (record_fact / record_finding / record_capability) e " +
	"DEVOLVA o veredito em texto (CONFIRMADA / REFUTADA / PARCIAL / INCONCLUSIVO) com o que falta. Não " +
	"inicie um comando longo novo."

func (a *Agent) Reset() {
	a.history = nil
	a.pendingProgram = ""
	a.obligationNudges = 0
}

func (a *Agent) notef(format string, args ...any) {
	if a.Out == nil {
		return
	}
	s := fmt.Sprintf(format, args...)
	if a.Tag != "" {
		s = prefixLines(s, "["+a.Tag+"] ")
	}
	io.WriteString(a.Out, s)
}

func prefixLines(s, prefix string) string {
	parts := strings.Split(s, "\n")
	for i, p := range parts {
		if p != "" {
			parts[i] = prefix + p
		}
	}
	return strings.Join(parts, "\n")
}

func (a *Agent) messages() []llm.Message {
	msgs := make([]llm.Message, 0, len(a.history)+1)
	if a.System != "" {
		msgs = append(msgs, llm.Message{Role: "system", Content: a.System})
	}
	return append(msgs, a.history...)
}

func (a *Agent) Run(ctx context.Context, userInput string) (string, error) {
	a.history = append(a.history, llm.Message{Role: "user", Content: userInput})
	a.badToolJSON = 0
	a.obligationNudges = 0

	maxSteps := a.MaxSteps
	if maxSteps == 0 {
		maxSteps = 24
	}
	// Folga (grace): quando há um teto de passos, não corte o worker no meio do teste
	// decisivo — avise uma vez no limite e deixe-o concluir e devolver o veredito.
	grace := 0
	if maxSteps > 0 {
		grace = maxSteps / 4
		if grace < 6 {
			grace = 6
		}
	}
	warnedBudget := false

	for step := 0; maxSteps < 0 || step < maxSteps+grace; step++ {
		if err := ctx.Err(); err != nil {
			return "", fmt.Errorf("parado: %w", err)
		}
		if maxSteps > 0 && step >= maxSteps && !warnedBudget {
			warnedBudget = true
			a.notef("  \033[33m⚠ orçamento de %d passos no fim — concluindo o teste em andamento (folga %d).\033[0m\n", maxSteps, grace)
			a.history = append(a.history, llm.Message{Role: "user", Content: lastCallMsg})
		}
		a.maybeCompact(ctx)
		msg, finish, err := a.LLM.Chat(ctx, a.messages(), a.Tools.Specs())
		if err != nil {
			return "", err
		}
		a.history = append(a.history, msg)

		var recovered []llm.ToolCall
		if len(msg.ToolCalls) == 0 {
			if recovered = llm.ExtractToolCalls(msg.Content); len(recovered) > 0 {
				msg.ToolCalls = recovered
				a.history[len(a.history)-1] = msg
			}
		}

		if len(msg.ToolCalls) == 0 {
			if llm.LooksLikeToolCallFence(msg.Content) {
				a.badToolJSON++
				a.notef("  ⚠ bloco de ferramenta com JSON inválido; pedindo reemissão (tentativa %d/%d)\n", a.badToolJSON, maxBadToolJSON)
				if a.badToolJSON >= maxBadToolJSON {
					return "", fmt.Errorf("modelo emitiu tool_calls inválidos %d vezes seguidas", a.badToolJSON)
				}
				a.history = append(a.history, llm.Message{Role: "user", Content: reemitToolMsg})
				continue
			}
			if a.pendingProgram != "" && a.obligationNudges < maxObligationNudges {
				a.obligationNudges++
				a.notef("  \033[33m⚠ regra rígida: você forjou %q e tentou concluir sem usá-lo — exigindo program_run (%d/%d).\033[0m\n", a.pendingProgram, a.obligationNudges, maxObligationNudges)
				if msg.Content != "" {
					a.notef("%s\n", msg.Content)
				}
				a.history = append(a.history, llm.Message{Role: "user", Content: fmt.Sprintf(obligationFinalMsg, a.pendingProgram, a.pendingProgram)})
				continue
			}
			if msg.Content != "" {
				a.notef("%s\n", msg.Content)
			}
			return msg.Content, nil
		}

		a.badToolJSON = 0
		if recovered == nil && msg.Content != "" {
			a.notef("%s\n", msg.Content)
		}
		_ = finish

		for _, tc := range msg.ToolCalls {
			if err := ctx.Err(); err != nil {
				return "", fmt.Errorf("parado: %w", err)
			}
			result := a.runToolCall(ctx, tc)
			a.history = append(a.history, llm.Message{
				Role:       "tool",
				ToolCallID: tc.ID,
				Name:       tc.Function.Name,
				Content:    result,
			})
		}
	}

	return "", fmt.Errorf("orçamento de %d passos (+%d de folga) esgotado sem resposta final", maxSteps, grace)
}

func (a *Agent) runToolCall(ctx context.Context, tc llm.ToolCall) string {
	name := tc.Function.Name
	args := tc.Function.Arguments
	preview := strings.TrimSpace(args)

	t, ok := a.Tools.Get(name)
	if !ok {
		a.notef("  ⚠ ferramenta desconhecida: %s\n", name)
		return "erro: ferramenta desconhecida: " + name
	}

	a.notef("  → %s %s\n", name, truncate(preview, 400))

	// REGRA RÍGIDA: se a forja acabou de criar um programa nesta missão, o agente é
	// OBRIGADO a usá-lo (program_run do mesmo nome) antes de qualquer outra
	// ferramenta. Qualquer chamada diferente é bloqueada até ele rodar o forjado.
	if a.pendingProgram != "" && !(name == "program_run" && toolArgName(args) == a.pendingProgram) {
		msg := fmt.Sprintf("REGRA RÍGIDA DA MISSÃO: você mandou a forja criar o programa %q e ele já está "+
			"COMPILADO. Antes de QUALQUER outra ferramenta você é obrigado a usá-lo: chame program_run "+
			"name=%q (com os argumentos do teste; use -h primeiro se precisar ver as flags). A chamada "+
			"%q foi BLOQUEADA até você rodar o programa forjado.", a.pendingProgram, a.pendingProgram, name)
		a.notef("  ✗ regra rígida: use o programa forjado %q antes de %s\n", a.pendingProgram, name)
		a.detail(name, preview, msg, false)
		return msg
	}

	if ok, reason := a.Guard.Check(name, preview); !ok {
		a.notef("  ✗ %s\n", reason)
		a.detail(name, preview, reason, false)
		return "a execução foi negada pelo portão de segurança: " + reason
	}

	out, err := t.Run(ctx, []byte(args))

	// Liga/desliga da REGRA RÍGIDA do programa forjado:
	switch name {
	case "program_run":
		if a.pendingProgram != "" && toolArgName(args) == a.pendingProgram {
			a.pendingProgram = "" // usou o programa forjado — obrigação cumprida
		}
	case "forge_program":
		if err == nil {
			if pn := toolArgName(args); pn != "" {
				a.pendingProgram = pn
				a.obligationNudges = 0
				a.notef("  \033[33m⚠ regra rígida: use o programa forjado %q (program_run) antes de qualquer outra ferramenta.\033[0m\n", pn)
			}
		}
	}

	if err != nil {
		// Recusa informativa da forja (nada foi forjado: já existe equivalente
		// ou mesmo nome). Entrega a mensagem ao worker — ela traz o comando
		// pronto para usar o que já existe — SEM marcar erro de execução e SEM
		// criar obrigação de "usar o programa forjado" (o switch acima já não a
		// cria, pois err != nil). Evita a obrigação fantasma que prendia o
		// worker a um programa inexistente.
		var ign *tool.ForjaIgnorada
		if errors.As(err, &ign) {
			a.notef("  ⟡ %s\n", truncate(collapse(ign.Msg), 300))
			a.detail(name, preview, ign.Msg, true)
			return ign.Msg
		}
		a.notef("  ✗ erro: %v\n", err)
		a.detail(name, preview, "erro: "+err.Error(), false)
		return "erro ao executar a ferramenta: " + err.Error()
	}
	// O registro forense (detail) e o proxy guardam o texto CRU do alvo. Só o
	// que o LLM vê passa pelo escudo anti-injeção.
	a.detail(name, preview, out, true)
	if a.Shield != nil && a.Shield.Untrusted(name) {
		shielded, nhits := a.Shield.Apply(name, out)
		if nhits > 0 {
			a.notef("  🛡 escudo: %d trecho(s) de possível prompt-injection em %s (modo %s)\n", nhits, name, a.Shield.Mode())
		}
		a.notef("  ✓ %s\n", truncate(collapse(shielded), 300))
		return shielded
	}
	a.notef("  ✓ %s\n", truncate(collapse(out), 300))
	return out
}

type detailWriter interface{ WriteDetail(line string) }

func (a *Agent) detail(tool, args, out string, ok bool) {
	d, isD := a.Out.(detailWriter)
	if !isD {
		return
	}
	b, err := json.Marshal(map[string]any{"tool": tool, "args": truncate(args, 20000), "out": truncate(out, 60000), "ok": ok})
	if err != nil {
		return
	}
	line := "  ⇢ " + string(b)
	if a.Tag != "" {
		line = "[" + a.Tag + "] " + line
	}
	d.WriteDetail(line)
}

// toolArgName extrai o campo "name" dos argumentos de forge_program/program_run,
// normalizado (minúsculas, sem espaços) para casar os dois lados da regra rígida.
func toolArgName(args string) string {
	var a struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	return strings.TrimSpace(strings.ToLower(a.Name))
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func collapse(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
