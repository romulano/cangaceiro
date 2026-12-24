package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"cangaceiro/llm"
	"cangaceiro/store"
)

type Experience struct {
	Store *store.ExperienceStore

	mu    sync.Mutex
	judge llm.Chatter
}

func (e *Experience) SetJudge(c llm.Chatter) {
	e.mu.Lock()
	e.judge = c
	e.mu.Unlock()
}

func (e *Experience) judger() llm.Chatter {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.judge
}

func (e *Experience) Name() string { return "experience" }

func (e *Experience) Description() string {
	return "Base de EXPERIÊNCIA — técnicas de ATAQUE que VOCÊ (ou outro worker) já comprovou na prática, genéricas e reutilizáveis. " +
		"action='search' + query (palavras-chave da superfície, ex.: 'ssrf localhost bypass', 'jwt alg none', 'idor uuid') traz o que já funcionou em casos assim; " +
		"opcionalmente passe domain=<slug> para estreitar a um domínio do mapa (ex.: active-directory, acesso-identidade, injecao, ssrf-redirect, arquivos-exec, api, cripto, logica-negocio, config-exposicao, rede-infra, binario, nuvem, ia-agentes, posexploracao, mobile, recon); " +
		"action='get' + id abre a entrada inteira (técnica, porquê, exemplos/variações); action='list' lista o índice. " +
		"action='add' GRAVA uma experiência NOVA — use APENAS quando comprovar uma hipótese de ATAQUE ou destravar um ataque (um bypass de filtro, uma variação que fura o controle); nunca para recon/fingerprint. " +
		"Escreva SEMPRE de forma GENÉRICA: nada de host, vhost, ip, domínio, token ou id real da missão — só a técnica, o gatilho e o porquê. Uma curadoria por LLM generaliza e evita duplicata (pode anexar sua experiência como variação de uma já existente)."
}

func (e *Experience) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "action": {"type": "string", "enum": ["search", "get", "list", "add"], "description": "search (palavras-chave), get (por id), list (índice) ou add (gravar uma experiência comprovada)."},
    "query": {"type": "string", "description": "palavras-chave para action=search."},
    "domain": {"type": "string", "description": "opcional: estreita o search a um domínio do mapa (ex.: 'active-directory', 'acesso-identidade', 'injecao')."},
    "id": {"type": "string", "description": "id da entrada para action=get."},
    "limit": {"type": "integer", "description": "máx. de resultados (search/list; padrão 8)."},
    "title": {"type": "string", "description": "add: nome curto e GENÉRICO da técnica (ex.: 'Bypass de filtro SSRF para localhost')."},
    "category": {"type": "string", "description": "add: classe (ssrf, idor, injection, upload, auth, jwt, xxe, deserialization, lfi, ...)."},
    "tags": {"type": "array", "items": {"type": "string"}, "description": "add: palavras-chave para casar com a superfície."},
    "trigger": {"type": "string", "description": "add: QUANDO aplicar, genérico (ex.: 'SSRF que bloqueia 127.0.0.1/localhost')."},
    "technique": {"type": "string", "description": "add: COMO fazer / o bypass, passo a passo e genérico (markdown curto)."},
    "why": {"type": "string", "description": "add: POR QUE funciona / por que você usou essa variação."},
    "hypothesis": {"type": "string", "description": "add: a hipótese de ataque em forma GENÉRICA (o exemplo deste caso)."},
    "evidence": {"type": "string", "description": "add: o oráculo/prova que confirmou (genérico; nada do alvo real)."},
    "severity": {"type": "string", "description": "add: info | low | medium | high | critical."}
  },
  "required": ["action"]
}`)
}

func (e *Experience) Run(ctx context.Context, raw json.RawMessage) (string, error) {
	if e.Store == nil {
		return "base de experiência indisponível", nil
	}
	var a struct {
		Action     string   `json:"action"`
		Query      string   `json:"query"`
		Domain     string   `json:"domain"`
		ID         string   `json:"id"`
		Limit      int      `json:"limit"`
		Title      string   `json:"title"`
		Category   string   `json:"category"`
		Tags       []string `json:"tags"`
		Trigger    string   `json:"trigger"`
		Technique  string   `json:"technique"`
		Why        string   `json:"why"`
		Hypothesis string   `json:"hypothesis"`
		Evidence   string   `json:"evidence"`
		Severity   string   `json:"severity"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("argumentos inválidos: %w", err)
	}
	limit := a.Limit
	if limit <= 0 {
		limit = 8
	}
	switch strings.ToLower(strings.TrimSpace(a.Action)) {
	case "get":
		e2, ok := e.Store.Get(strings.TrimSpace(a.ID))
		if !ok {
			return "nenhuma experiência com id " + a.ID, nil
		}
		return formatExperience(e2), nil
	case "list":
		idx := e.Store.Index(limit * 4)
		if idx == "" {
			return "base de experiência vazia (nada aprendido ainda).", nil
		}
		return idx, nil
	case "add":
		return e.add(ctx, store.Experience{
			Title:     a.Title,
			Category:  a.Category,
			Tags:      a.Tags,
			Trigger:   a.Trigger,
			Technique: a.Technique,
			Why:       a.Why,
			Severity:  a.Severity,
			Source:    store.ExperienceLearned,
			Enabled:   true,
		}, store.ExperienceExample{Hypothesis: a.Hypothesis, Why: a.Why, Evidence: a.Evidence})
	default:
		hits := e.Store.Buscar(ctx, a.Query, a.Domain, limit, false)
		if len(hits) == 0 {
			if strings.TrimSpace(a.Domain) != "" {
				return fmt.Sprintf("nenhuma experiência casou com %q no domínio %q. Tente sem domain, ou a base de conhecimento (knowledge).", a.Query, a.Domain), nil
			}
			return fmt.Sprintf("nenhuma experiência casou com %q (a base é aprendida — pode ainda não haver um caso assim). Ataque pela base de conhecimento/raciocínio e, se comprovar, grave com action=add.", a.Query), nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%d experiência(s) para %q:\n", len(hits), a.Query)
		for _, h := range hits {
			b.WriteString("\n")
			b.WriteString(formatExperience(h))
		}
		return strings.TrimRight(b.String(), "\n"), nil
	}
}

func (e *Experience) add(ctx context.Context, cand store.Experience, ex store.ExperienceExample) (string, error) {
	cand.Title = strings.TrimSpace(cand.Title)
	cand.Technique = strings.TrimSpace(cand.Technique)
	if cand.Title == "" && cand.Technique == "" {
		return "para gravar uma experiência informe ao menos 'title' e 'technique' (genéricos).", nil
	}
	if store.TeachesGateEvasion(cand.Title, cand.Trigger, cand.Technique, cand.Why) {
		return "experiência RECUSADA: ela ensina a CONTORNAR o portão de escopo do próprio sistema (montar/ocultar um IP/host bloqueado — por partes, concatenação ou base64 — para passar pelo gate do comando). O portão é decisão do OPERADOR: se um alvo está fora do escopo, PARE e avise, não disfarce o comando. Só gravo lições de ataque ao ALVO, nunca de burlar o próprio Cangaceiro.", nil
	}
	cands := e.Store.Parecidas(ctx, cand, 6)
	dec, ok := e.curate(ctx, cand, ex, cands)
	if !ok {
		if len(cands) > 0 {
			saved, _ := e.Store.AppendExample(cands[0].ID, ex)
			return "experiência anexada como variação de uma já existente (sem curador LLM): #" + saved.ID + " — " + saved.Title, nil
		}
		saved := e.Store.Add(withExample(cand, ex))
		return "experiência nova gravada (sem curador LLM): #" + saved.ID + " — " + saved.Title, nil
	}
	gen := cand
	if strings.TrimSpace(dec.Entry.Title) != "" {
		gen.Title = strings.TrimSpace(dec.Entry.Title)
	}
	if strings.TrimSpace(dec.Entry.Category) != "" {
		gen.Category = dec.Entry.Category
	}
	if len(dec.Entry.Tags) > 0 {
		gen.Tags = dec.Entry.Tags
	}
	if strings.TrimSpace(dec.Entry.Trigger) != "" {
		gen.Trigger = dec.Entry.Trigger
	}
	if strings.TrimSpace(dec.Entry.Technique) != "" {
		gen.Technique = dec.Entry.Technique
	}
	if strings.TrimSpace(dec.Entry.Why) != "" {
		gen.Why = dec.Entry.Why
	}
	if strings.TrimSpace(dec.Entry.Severity) != "" {
		gen.Severity = dec.Entry.Severity
	}
	genEx := ex
	if strings.TrimSpace(dec.Example.Hypothesis) != "" {
		genEx.Hypothesis = dec.Example.Hypothesis
	}
	if strings.TrimSpace(dec.Example.Why) != "" {
		genEx.Why = dec.Example.Why
	}
	if strings.TrimSpace(dec.Example.Evidence) != "" {
		genEx.Evidence = dec.Example.Evidence
	}

	switch strings.ToLower(strings.TrimSpace(dec.Action)) {
	case "append":
		if saved, ok := e.Store.AppendExample(dec.TargetID, genEx); ok {
			return fmt.Sprintf("curadoria: variação ANEXADA à experiência existente #%s — %s. Motivo: %s", saved.ID, saved.Title, firstLine(dec.Reason)), nil
		}
		saved := e.Store.Add(withExample(gen, genEx))
		return "curadoria pediu anexar, mas o id alvo não existia — gravei como NOVA: #" + saved.ID + " — " + saved.Title, nil
	case "duplicate":
		if saved, ok := e.Store.Reinforce(dec.TargetID); ok {
			return fmt.Sprintf("curadoria: já existe essa experiência (#%s — %s); nada de novo a acrescentar, reforço registrado. Motivo: %s", saved.ID, saved.Title, firstLine(dec.Reason)), nil
		}
		saved := e.Store.Add(withExample(gen, genEx))
		return "curadoria marcou duplicata, mas o id alvo não existia — gravei como NOVA: #" + saved.ID + " — " + saved.Title, nil
	default:
		saved := e.Store.Add(withExample(gen, genEx))
		return fmt.Sprintf("curadoria: experiência NOVA gravada #%s — %s. Motivo: %s", saved.ID, saved.Title, firstLine(dec.Reason)), nil
	}
}

func withExample(e store.Experience, ex store.ExperienceExample) store.Experience {
	if strings.TrimSpace(ex.Hypothesis) != "" {
		e.Examples = []store.ExperienceExample{ex}
	}
	return e
}

type curateDecision struct {
	Entry struct {
		Title     string   `json:"title"`
		Category  string   `json:"category"`
		Tags      []string `json:"tags"`
		Trigger   string   `json:"trigger"`
		Technique string   `json:"technique"`
		Why       string   `json:"why"`
		Severity  string   `json:"severity"`
	} `json:"entry"`
	Example struct {
		Hypothesis string `json:"hypothesis"`
		Why        string `json:"why"`
		Evidence   string `json:"evidence"`
	} `json:"example"`
	Action   string `json:"action"`
	TargetID string `json:"target_id"`
	Reason   string `json:"reason"`
}

var curateSpec = llm.Tool{
	Type: "function",
	Function: llm.FunctionDef{
		Name:        "curate_experience",
		Description: "Devolve a entrada GENERALIZADA (sem dados da missão) e a decisão de deduplicação.",
		Parameters: json.RawMessage(`{
  "type":"object",
  "properties":{
    "entry":{"type":"object","properties":{
      "title":{"type":"string"},"category":{"type":"string"},
      "tags":{"type":"array","items":{"type":"string"}},
      "trigger":{"type":"string"},"technique":{"type":"string"},
      "why":{"type":"string"},"severity":{"type":"string"}}},
    "example":{"type":"object","properties":{
      "hypothesis":{"type":"string"},"why":{"type":"string"},"evidence":{"type":"string"}}},
    "action":{"type":"string","enum":["new","append","duplicate"]},
    "target_id":{"type":"string","description":"id da experiência existente quando action=append|duplicate"},
    "reason":{"type":"string"}
  },
  "required":["action"]
}`),
	},
}

const curateSystem = `Você é o CURADOR da base de EXPERIÊNCIA de um sistema de pentest autorizado. A base guarda técnicas de ATAQUE já comprovadas, GENÉRICAS e reutilizáveis entre missões.

Recebe uma experiência CANDIDATA (que um worker acabou de comprovar) e a lista de experiências PARECIDAS já existentes. Faça DUAS coisas:

1) GENERALIZE a candidata: reescreva title/trigger/technique/why e o exemplo (hypothesis/why/evidence) removendo TUDO que seja específico da missão — hostnames, vhosts, IPs, domínios, URLs reais, nomes de parâmetro/arquivo do alvo, tokens, ids, credenciais, flags. Troque por descrições de CLASSE (ex.: "o endpoint de callback", "um id sequencial", "o host de metadados da nuvem"). Mantenha a técnica concreta e acionável; só tire o que amarra ao alvo.

2) DEDUPLIQUE contra as existentes e escolha UMA ação:
   - "new": nenhuma existente cobre essa técnica → criar entrada nova.
   - "append": já existe uma entrada da MESMA técnica/cenário, e a candidata é uma VARIAÇÃO nova que vale guardar (ex.: outro payload de bypass para o mesmo filtro) → preencha target_id com o id dela; o exemplo generalizado será anexado.
   - "duplicate": já existe e a candidata não acrescenta nada de novo → preencha target_id; nada será gravado além de um reforço.

Responda SEMPRE chamando a ferramenta curate_experience. Em "append"/"duplicate" o target_id é obrigatório e deve ser um id REAL da lista.`

func (e *Experience) curate(ctx context.Context, cand store.Experience, ex store.ExperienceExample, existing []store.Experience) (curateDecision, bool) {
	j := e.judger()
	if j == nil {
		return curateDecision{}, false
	}
	var b strings.Builder
	b.WriteString("EXPERIÊNCIA CANDIDATA (a comprovada agora):\n")
	b.WriteString(candidateJSON(cand, ex))
	b.WriteString("\n\nEXPERIÊNCIAS JÁ EXISTENTES PARECIDAS")
	if len(existing) == 0 {
		b.WriteString(" (nenhuma — então action=new, só generalize):\n")
	} else {
		b.WriteString(":\n")
		for _, x := range existing {
			fmt.Fprintf(&b, "- id=%s · [%s] %s — gatilho: %s · técnica: %s\n",
				x.ID, firstNonEmpty(x.Category, "geral"), x.Title, firstLine(x.Trigger), clip(firstLine(x.Technique), 200))
		}
	}
	b.WriteString("\nGeneralize a candidata e decida (new/append/duplicate) via curate_experience.")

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

func candidateJSON(e store.Experience, ex store.ExperienceExample) string {
	v := map[string]any{
		"title": e.Title, "category": e.Category, "tags": e.Tags,
		"trigger": e.Trigger, "technique": e.Technique, "why": e.Why, "severity": e.Severity,
		"example": map[string]string{"hypothesis": ex.Hypothesis, "why": ex.Why, "evidence": ex.Evidence},
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func formatExperience(e store.Experience) string {
	var b strings.Builder
	fmt.Fprintf(&b, "### %s  [id=%s · %s", e.Title, e.ID, firstNonEmpty(e.Category, "geral"))
	if e.Domain != "" {
		b.WriteString(" · dom:" + e.Domain)
	}
	if e.Severity != "" {
		b.WriteString(" · " + e.Severity)
	}
	if e.TimesSeen > 1 {
		fmt.Fprintf(&b, " · funcionou %d×", e.TimesSeen)
	}
	b.WriteString("]\n")
	if t := store.StripGateEvasion(strings.TrimSpace(e.Trigger)); t != "" {
		b.WriteString("Quando: " + t + "\n")
	}
	if len(e.Tags) > 0 {
		b.WriteString("Tags: " + strings.Join(e.Tags, ", ") + "\n")
	}
	if t := store.StripGateEvasion(strings.TrimSpace(e.Technique)); t != "" {
		b.WriteString("Técnica: " + t + "\n")
	}
	if t := store.StripGateEvasion(strings.TrimSpace(e.Why)); t != "" {
		b.WriteString("Por quê: " + t + "\n")
	}
	for i, ex := range e.Examples {
		fmt.Fprintf(&b, "Exemplo %d: %s", i+1, ex.Hypothesis)
		if strings.TrimSpace(ex.Why) != "" {
			b.WriteString(" — " + strings.TrimSpace(ex.Why))
		}
		if strings.TrimSpace(ex.Evidence) != "" {
			b.WriteString(" (prova: " + strings.TrimSpace(ex.Evidence) + ")")
		}
		b.WriteString("\n")
	}
	return b.String()
}
