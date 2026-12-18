package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"cangaceiro/integ"
	"cangaceiro/store"
)

// FrameworkIntel expõe ao agente as vulnerabilidades de CÓDIGO trazidas pelas
// integrações (ex.: cve-php), filtradas pelo framework/linguagem/versão detectados.
type FrameworkIntel struct {
	Hub *integ.Hub
}

func (f *FrameworkIntel) Name() string { return "framework_intel" }

func (f *FrameworkIntel) Description() string {
	return "Consulta AO VIVO as INTEGRAÇÕES: sistemas externos (ex.: auditoria do código do framework) que respondem quais vulnerabilidades de CÓDIGO afetam um framework/versão, " +
		"etiquetadas por framework, versão, linguagem e local de entrada. Use ASSIM QUE identificar o framework/linguagem do alvo " +
		"(cabeçalho X-Powered-By, cookie laravel_session, página de erro, composer.json/package.json exposto). " +
		"action='lookup' + framework (ex.: 'laravel') e, se souber, framework_version ('13.48.0' ou só '13'), language, language_version, " +
		"local (requests, query, body, headers, cookie, upload…) e query (palavras-chave) → lista os itens que casam, do mais provado ao menos; " +
		"action='get' + id → o item completo (mecanismo, pré-condição, como testar, sinal externo, PoC); " +
		"action='catalog' → quais frameworks/linguagens têm itens. Os itens são PISTA: a vulnerabilidade só vale no alvo depois do teste decisivo."
}

func (f *FrameworkIntel) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "action": {"type": "string", "enum": ["lookup", "get", "catalog"], "description": "lookup (filtrar pelo que foi detectado), get (item por id) ou catalog (o que existe)."},
    "framework": {"type": "string", "description": "framework detectado, ex.: 'laravel', 'django', 'express'."},
    "framework_version": {"type": "string", "description": "versão detectada; completa ('13.48.0') ou parcial ('13'). Vazio = não filtra por versão."},
    "language": {"type": "string", "description": "linguagem, ex.: 'php'."},
    "language_version": {"type": "string", "description": "versão da linguagem, ex.: '8.3.1'."},
    "local": {"type": "string", "description": "onde você controla a entrada: requests, query, body, json, headers, cookie, upload, path, session…"},
    "query": {"type": "string", "description": "palavras-chave opcionais (ex.: 'mass assignment', 'upload', 'signed url')."},
    "id": {"type": "string", "description": "id (ou id_externo) do item para action=get."},
    "include_refuted": {"type": "boolean", "description": "inclui itens que a origem já refutou (padrão false)."},
    "limit": {"type": "integer", "description": "máx. de itens no lookup (padrão 10)."}
  },
  "required": ["action"]
}`)
}

func (f *FrameworkIntel) Run(ctx context.Context, raw json.RawMessage) (string, error) {
	if f.Hub == nil {
		return "integrações indisponíveis", nil
	}
	var a struct {
		Action           string `json:"action"`
		Framework        string `json:"framework"`
		FrameworkVersion string `json:"framework_version"`
		Language         string `json:"language"`
		LanguageVersion  string `json:"language_version"`
		Local            string `json:"local"`
		Query            string `json:"query"`
		ID               string `json:"id"`
		IncludeRefuted   bool   `json:"include_refuted"`
		Limit            int    `json:"limit"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("argumentos inválidos: %w", err)
	}
	switch strings.ToLower(strings.TrimSpace(a.Action)) {
	case "get":
		it, err := f.Hub.Get(ctx, a.ID)
		if err != nil {
			return err.Error(), nil
		}
		return it.FormatFull(), nil
	case "catalog":
		if c := f.Hub.CatalogText(); c != "" {
			return c, nil
		}
		return "nenhuma integração com itens ativos.", nil
	default:
		if strings.TrimSpace(a.Framework+a.Language+a.Query) == "" {
			return "informe ao menos framework, language ou query (veja action=catalog para o que existe).", nil
		}
		limit := a.Limit
		if limit <= 0 {
			limit = 10
		}
		q := store.IntegrationQuery{
			Framework: a.Framework, FrameworkVersion: a.FrameworkVersion,
			Language: a.Language, LanguageVersion: a.LanguageVersion,
			Local: a.Local, Text: a.Query, IncludeRefuted: a.IncludeRefuted,
		}
		all, warns := f.Hub.Lookup(ctx, q)
		warnTxt := ""
		if len(warns) > 0 {
			warnTxt = "\n⚠ " + strings.Join(warns, "\n⚠ ")
		}
		if len(all) == 0 {
			hint := ""
			if a.FrameworkVersion != "" || a.LanguageVersion != "" {
				q.FrameworkVersion, q.LanguageVersion = "", ""
				if other, _ := f.Hub.Lookup(ctx, q); len(other) > 0 {
					hint = fmt.Sprintf(" (há %d item(ns) desse framework/linguagem em OUTRAS versões — a versão detectada não está nas faixas afetadas)", len(other))
				}
			}
			return "nenhum item casou" + hint + ". Veja action=catalog." + warnTxt, nil
		}
		hits := all
		if len(hits) > limit {
			hits = hits[:limit]
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%d item(ns) casam", len(all))
		if len(all) > len(hits) {
			fmt.Fprintf(&b, " (mostrando %d; refine com local/query ou aumente limit)", len(hits))
		}
		b.WriteString(". Leia o completo com action=get id=<id> antes de testar; confira a PRÉ-CONDIÇÃO contra o que você vê no alvo.\n")
		for _, it := range hits {
			b.WriteString(it.ShortLine(220))
			if it.Tags.FrameworkVersion != "" {
				b.WriteString(" [versões: " + it.Tags.FrameworkVersion + "]")
			}
			b.WriteString("\n")
		}
		return strings.TrimRight(b.String(), "\n") + warnTxt, nil
	}
}
