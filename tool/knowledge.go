package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"

	"cangaceiro/llm"
	"cangaceiro/store"
)

type Knowledge struct {
	Store *store.KnowledgeStore

	mu       sync.Mutex
	escrivao llm.Chatter // LLM do escrivão (perfil papel "escrivao", se houver)
	reserva  llm.Chatter // LLM corrente da missão: usada se a do escrivão falhar
	out      io.Writer
	lavrados map[int64]bool // achados que o escrivão já julgou

	// escrita põe as gravações em fila: a segunda só é julgada depois de a primeira
	// estar na base, senão dois workers gravariam a mesma lição ao mesmo tempo.
	escrita sync.Mutex
}

// SetEscrivao define a LLM que julga, confere e escreve o que entra na base, e a de
// reserva (nil = sem reserva). out recebe as linhas "[escrivao]" do log.
func (k *Knowledge) SetEscrivao(primaria, reserva llm.Chatter, out io.Writer) {
	k.mu.Lock()
	k.escrivao, k.reserva, k.out = primaria, reserva, out
	k.mu.Unlock()
}

func (k *Knowledge) escrivaes() []llm.Chatter {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []llm.Chatter
	for _, c := range []llm.Chatter{k.escrivao, k.reserva} {
		if c != nil {
			out = append(out, c)
		}
	}
	return out
}

func (k *Knowledge) Name() string { return "knowledge" }

func (k *Knowledge) Description() string {
	return "Consulta a BASE DE CONHECIMENTO DE ATAQUE (padrões conhecidos de bug bounty/CVE). " +
		"Use antes de atacar uma superfície para puxar a técnica concreta de um padrão (como explorar, o que testar). " +
		"action='search' + query (palavras-chave do alvo, ex.: 'jwt none', 'idor id', 'ssrf webhook') devolve os padrões que casam; " +
		"opcionalmente passe domain=<slug> para estreitar a um domínio do mapa (ex.: active-directory, acesso-identidade, injecao, ssrf-redirect, arquivos-exec, api, cripto, logica-negocio, config-exposicao, rede-infra, binario, nuvem, ia-agentes, posexploracao, mobile, recon); " +
		"action='get' + id devolve a entrada completa; action='list' devolve o índice. Prefira search quando tiver um alvo concreto em mãos. " +
		"action='add' GRAVA um padrão NOVO — use APENAS quando comprovar uma hipótese de ATAQUE ou destravar um ataque (um bypass de filtro, uma variação que fura o controle); nunca para recon/fingerprint. " +
		"Escreva SEMPRE de forma GENÉRICA: nada de host, vhost, ip, domínio, token ou id real da missão — só a técnica, o gatilho e o porquê. O ESCRIVÃO (LLM própria) julga se entra, confere se já existe e escreve o registro final."
}

func (k *Knowledge) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "action": {"type": "string", "enum": ["search", "get", "list", "add"], "description": "search (por palavras-chave), get (por id), list (índice) ou add (gravar o que você comprovou)."},
    "query": {"type": "string", "description": "palavras-chave para action=search (ex.: 'jwt alg none', 'upload pdf ghostscript')."},
    "domain": {"type": "string", "description": "opcional: estreita o search a um domínio do mapa (ex.: 'active-directory', 'acesso-identidade', 'injecao')."},
    "id": {"type": "string", "description": "id da entrada para action=get."},
    "limit": {"type": "integer", "description": "máx. de resultados (search/list; padrão 8)."},
    "title": {"type": "string", "description": "add: nome curto e GENÉRICO da técnica (ex.: 'Bypass de filtro SSRF para localhost')."},
    "category": {"type": "string", "description": "add: classe (ssrf, idor, injection, upload, auth, jwt, xxe, deserialization, lfi, ...)."},
    "tags": {"type": "array", "items": {"type": "string"}, "description": "add: palavras-chave para casar com a superfície."},
    "trigger": {"type": "string", "description": "add: QUANDO aplicar, genérico (ex.: 'SSRF que bloqueia 127.0.0.1/localhost')."},
    "technique": {"type": "string", "description": "add: COMO fazer / o bypass, passo a passo e genérico (markdown curto)."},
    "why": {"type": "string", "description": "add: POR QUE funciona / por que você usou essa variação."},
    "hypothesis": {"type": "string", "description": "add: a hipótese de ataque testada, em forma GENÉRICA (o caso)."},
    "severity": {"type": "string", "description": "add: info | low | medium | high | critical."}
  },
  "required": ["action"]
}`)
}

func (k *Knowledge) Run(ctx context.Context, raw json.RawMessage) (string, error) {
	if k.Store == nil {
		return "base de conhecimento indisponível", nil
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
		e, ok := k.Store.Get(strings.TrimSpace(a.ID))
		if !ok {
			return "nenhuma entrada com id " + a.ID, nil
		}
		return formatEntry(e), nil
	case "list":
		idx := k.Store.Index(limit * 4)
		if idx == "" {
			return "base de conhecimento vazia (nenhum padrão habilitado).", nil
		}
		return idx, nil
	case "add":
		return k.add(ctx, licao{Title: a.Title, Category: a.Category, Tags: a.Tags, Trigger: a.Trigger,
			Technique: a.Technique, Why: a.Why, Hypothesis: a.Hypothesis, Severity: a.Severity})
	default:
		// Normaliza o domínio informado pelo LLM para um slug do mapa (ex.: sqli→injecao,
		// mysql→rede-infra). Não reconhecido vira "" (busca sem filtro) em vez de um filtro
		// que casaria ZERO em silêncio.
		raw := strings.TrimSpace(a.Domain)
		dom := store.NormalizeDomain(a.Domain)
		hits := k.Store.Buscar(ctx, a.Query, dom, limit, false)
		if len(hits) == 0 {
			if raw != "" && dom == "" {
				return fmt.Sprintf("nenhum padrão casou com %q (o domínio %q não é um slug do mapa; busquei SEM filtro de domínio). Tente outro domínio do mapa ou termos mais gerais.", a.Query, raw), nil
			}
			if dom != "" {
				return fmt.Sprintf("nenhum padrão casou com %q no domínio %q. Tente sem domain, ou outro domínio do mapa.", a.Query, dom), nil
			}
			return fmt.Sprintf("nenhum padrão casou com %q. Tente termos mais gerais (ex.: 'auth', 'idor', 'ssrf', 'jwt', 'upload').", a.Query), nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%d padrão(ões) para %q:\n", len(hits), a.Query)
		for _, e := range hits {
			b.WriteString("\n")
			b.WriteString(formatEntry(e))
		}
		return strings.TrimRight(b.String(), "\n"), nil
	}
}

func formatEntry(e store.Knowledge) string {
	var b strings.Builder
	fmt.Fprintf(&b, "### %s  [id=%s · %s", e.Title, e.ID, firstNonEmpty(e.Category, "geral"))
	if e.Domain != "" {
		b.WriteString(" · dom:" + e.Domain)
	}
	if e.Severity != "" {
		b.WriteString(" · " + e.Severity)
	}
	if e.Source == store.KnowledgeLearned {
		b.WriteString(" · aprendido em missão")
	}
	b.WriteString("]\n")
	if t := store.StripGateEvasion(strings.TrimSpace(e.Trigger)); t != "" {
		b.WriteString("Quando: " + t + "\n")
	}
	if len(e.Tags) > 0 {
		b.WriteString("Tags: " + strings.Join(e.Tags, ", ") + "\n")
	}
	if t := store.StripGateEvasion(strings.TrimSpace(e.Technique)); t != "" {
		b.WriteString(t + "\n")
	}
	if strings.TrimSpace(e.SourceURL) != "" {
		b.WriteString("Fonte: " + e.SourceURL + "\n")
	}
	return b.String()
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
