package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"cangaceiro/llm"
	"cangaceiro/store"
)

// licao é o que um worker comprovou e quer gravar na base de conhecimento.
type licao struct {
	Title      string   `json:"title"`
	Category   string   `json:"category"`
	Tags       []string `json:"tags"`
	Trigger    string   `json:"trigger"`
	Technique  string   `json:"technique"`
	Why        string   `json:"why"`
	Hypothesis string   `json:"hypothesis"`
	Severity   string   `json:"severity"`
}

func (l licao) caso() string {
	h, w := strings.TrimSpace(l.Hypothesis), strings.TrimSpace(l.Why)
	if h != "" && w != "" {
		return h + " — " + w
	}
	return h
}

func (l licao) conhecimento() store.Knowledge {
	t := strings.TrimSpace(l.Technique)
	if w := strings.TrimSpace(l.Why); w != "" {
		t = strings.TrimSpace(t + "\n\nPor quê: " + w)
	}
	return store.Knowledge{Title: strings.TrimSpace(l.Title), Category: l.Category, Tags: l.Tags, Trigger: l.Trigger,
		Technique: t, Severity: l.Severity, Source: store.KnowledgeLearned, Enabled: true}
}

// com sobrepõe os campos que a curadoria preencheu.
func (l licao) com(g licao) licao {
	pega := func(novo, velho string) string {
		if strings.TrimSpace(novo) != "" {
			return strings.TrimSpace(novo)
		}
		return velho
	}
	l.Title, l.Category, l.Trigger = pega(g.Title, l.Title), pega(g.Category, l.Category), pega(g.Trigger, l.Trigger)
	l.Technique, l.Why = pega(g.Technique, l.Technique), pega(g.Why, l.Why)
	l.Hypothesis, l.Severity = pega(g.Hypothesis, l.Hypothesis), pega(g.Severity, l.Severity)
	if len(g.Tags) > 0 {
		l.Tags = g.Tags
	}
	return l
}

func (k *Knowledge) add(ctx context.Context, l licao) (string, error) {
	if strings.TrimSpace(l.Title) == "" || strings.TrimSpace(l.Technique) == "" {
		return "para gravar um padrão informe ao menos 'title' e 'technique' (genéricos).", nil
	}
	const recusa = "padrão RECUSADO: ele ensina a CONTORNAR o portão de escopo do próprio sistema (montar/ocultar um IP/host bloqueado — por partes, concatenação ou base64 — para passar pelo gate do comando). O portão é decisão do OPERADOR: se um alvo está fora do escopo, PARE e avise, não disfarce o comando. Só gravo lições de ataque ao ALVO, nunca de burlar o próprio Cangaceiro."
	if store.TeachesGateEvasion(l.Title, l.Trigger, l.Technique, l.Why, l.Hypothesis) {
		return recusa, nil
	}
	parecidos := k.Store.Parecidas(ctx, l.conhecimento(), 6)
	dec, ok := k.curate(ctx, l, parecidos)
	if !ok {
		// Sem curador não dá para julgar semelhança: grava à parte em vez de mexer num item existente.
		saved := k.Store.Add(l.conhecimento())
		return "padrão novo gravado (sem curador LLM): #" + saved.ID + " — " + saved.Title, nil
	}
	gen := l.com(dec.Entry)
	if store.TeachesGateEvasion(gen.Title, gen.Trigger, gen.Technique, gen.Why, gen.Hypothesis) {
		return recusa, nil
	}
	acao := strings.ToLower(strings.TrimSpace(dec.Action))
	if acao == "append" || acao == "duplicate" {
		// O id tem de ser um dos que o curador viu: senão ele mexeria num item alheio.
		for _, p := range parecidos {
			if p.ID != strings.TrimSpace(dec.TargetID) {
				continue
			}
			if acao == "duplicate" {
				return fmt.Sprintf("curadoria: a base já tem esse padrão (#%s — %s); nada a acrescentar. Motivo: %s", p.ID, p.Title, firstLine(dec.Reason)), nil
			}
			if saved, ok := k.Store.AppendCase(p.ID, gen.caso()); ok {
				return fmt.Sprintf("curadoria: caso ANEXADO ao padrão existente #%s — %s. Motivo: %s", saved.ID, saved.Title, firstLine(dec.Reason)), nil
			}
		}
	}
	saved := k.Store.Add(gen.conhecimento())
	return fmt.Sprintf("curadoria: padrão NOVO gravado #%s — %s. Motivo: %s", saved.ID, saved.Title, firstLine(dec.Reason)), nil
}

type curateDecision struct {
	Entry    licao  `json:"entry"`
	Action   string `json:"action"`
	TargetID string `json:"target_id"`
	Reason   string `json:"reason"`
}

var curateSpec = llm.Tool{
	Type: "function",
	Function: llm.FunctionDef{
		Name:        "curate_knowledge",
		Description: "Devolve o padrão GENERALIZADO (sem dados da missão) e a decisão de deduplicação.",
		Parameters: json.RawMessage(`{
  "type":"object",
  "properties":{
    "entry":{"type":"object","properties":{
      "title":{"type":"string"},"category":{"type":"string"},
      "tags":{"type":"array","items":{"type":"string"}},
      "trigger":{"type":"string"},"technique":{"type":"string"},
      "why":{"type":"string"},"hypothesis":{"type":"string"},"severity":{"type":"string"}}},
    "action":{"type":"string","enum":["new","append","duplicate"]},
    "target_id":{"type":"string","description":"id do padrão existente quando action=append|duplicate"},
    "reason":{"type":"string"}
  },
  "required":["action"]
}`),
	},
}

const curateSystem = `Você é o CURADOR da BASE DE CONHECIMENTO DE ATAQUE de um sistema de pentest autorizado. A base guarda técnicas GENÉRICAS e reutilizáveis entre missões.

Recebe um padrão CANDIDATO (que um worker acabou de comprovar) e a lista de padrões PARECIDOS já existentes. Faça DUAS coisas:

1) GENERALIZE o candidato: reescreva title/trigger/technique/why/hypothesis removendo TUDO que seja específico da missão — hostnames, vhosts, IPs, domínios, URLs reais, nomes de parâmetro/arquivo do alvo, tokens, ids, credenciais, flags. Troque por descrições de CLASSE (ex.: "o endpoint de callback", "um id sequencial", "o host de metadados da nuvem"). Mantenha a técnica concreta e acionável; só tire o que amarra ao alvo.

2) DEDUPLIQUE contra os existentes e escolha UMA ação:
   - "new": nenhum existente cobre essa técnica → criar padrão novo.
   - "append": já existe um padrão da MESMA técnica/cenário, e o candidato é uma VARIAÇÃO nova que vale guardar (ex.: outro payload de bypass para o mesmo filtro) → preencha target_id; hypothesis e why generalizados serão anexados a ele.
   - "duplicate": já existe e o candidato não acrescenta nada de novo → preencha target_id; nada será gravado.

Responda SEMPRE chamando a ferramenta curate_knowledge. Em "append"/"duplicate" o target_id é obrigatório e deve ser um id REAL da lista.`

func (k *Knowledge) curate(ctx context.Context, l licao, existentes []store.Knowledge) (curateDecision, bool) {
	j := k.judger()
	if j == nil {
		return curateDecision{}, false
	}
	cand, _ := json.MarshalIndent(l, "", "  ")
	var b strings.Builder
	b.WriteString("PADRÃO CANDIDATO (comprovado agora):\n" + string(cand) + "\n\nPADRÕES JÁ EXISTENTES PARECIDOS")
	if len(existentes) == 0 {
		b.WriteString(" (nenhum — então action=new, só generalize):\n")
	} else {
		b.WriteString(":\n")
		for _, x := range existentes {
			fmt.Fprintf(&b, "- id=%s · [%s] %s — gatilho: %s · técnica: %s\n",
				x.ID, firstNonEmpty(x.Category, "geral"), x.Title, firstLine(x.Trigger), clip(firstLine(x.Technique), 200))
		}
	}
	b.WriteString("\nGeneralize o candidato e decida (new/append/duplicate) via curate_knowledge.")

	msg, _, err := j.Chat(ctx, []llm.Message{
		{Role: "system", Content: curateSystem},
		{Role: "user", Content: b.String()},
	}, []llm.Tool{curateSpec})
	if err != nil {
		return curateDecision{}, false
	}
	calls := msg.ToolCalls
	if len(calls) == 0 {
		calls = llm.ExtractToolCalls(msg.Content)
	}
	for _, c := range calls {
		if !strings.Contains(strings.ToLower(c.Function.Name), "curate") {
			continue
		}
		var dec curateDecision
		if json.Unmarshal([]byte(c.Function.Arguments), &dec) == nil && strings.TrimSpace(dec.Action) != "" {
			return dec, true
		}
	}
	return curateDecision{}, false
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
