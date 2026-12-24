package rag

import (
	"encoding/json"
	"regexp"
	"strings"

	"cangaceiro/intel"
	"cangaceiro/store"
)

const (
	prefixoMissao = "missao:"
	// Item desligado fica guardado, mas isolado: busca nenhuma na base o vê.
	subDesativados = "desativados"
)

var (
	reCategoria = regexp.MustCompile(`[^a-z0-9._:-]+`)
	reTarefa    = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,100}$`)

	reservadas = map[string]bool{
		store.RagConhecimento: true, store.RagExperiencia: true,
		store.RagFato: true, store.RagAchado: true, store.RagIntel: true,
	}
)

// categorias monta as etiquetas: a base, base:domínio (filtro por domínio) e as
// categorias/tags livres. Etiqueta livre reservada ou com prefixo reservado é ignorada.
func categorias(base, dominio string, livres ...string) []string {
	out := []string{base, base + ":" + dominio}
	seen := map[string]bool{out[0]: true, out[1]: true}
	for _, t := range livres {
		t = reCategoria.ReplaceAllString(strings.ToLower(strings.TrimSpace(t)), "-")
		t = strings.TrimLeft(t, "._:-")
		if len(t) > 63 {
			t = t[:63]
		}
		raiz, _, _ := strings.Cut(t, ":")
		if t == "" || seen[t] || reservadas[raiz] || strings.HasPrefix(raiz, "intel-") {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out
}

// corta limita s a n bytes sem partir um caractere e troca bytes nulos/UTF-8 inválido
// (o Postgres recusa os dois).
func corta(s string, n int) string {
	s = strings.TrimSpace(strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", " "), " "))
	if len(s) > n {
		s = strings.TrimSpace(strings.ToValidUTF8(s[:n], ""))
	}
	return s
}

const (
	maxTitulo = 900
	maxTexto  = 1 << 20
)

func texto(linhas ...string) string {
	var b strings.Builder
	for i := 0; i+1 < len(linhas); i += 2 {
		if v := strings.TrimSpace(linhas[i+1]); v != "" {
			b.WriteString(linhas[i] + v + "\n")
		}
	}
	return corta(b.String(), maxTexto)
}

// registro devolve o item completo para guardar em metadados (guardado, não buscado): é
// dele que o cangaceiro reabre a base.
func registro(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var x any
	json.Unmarshal(b, &x)
	return semNulos(x)
}

// semNulos troca o caractere NUL, que o jsonb do Postgres recusa.
func semNulos(v any) any {
	switch x := v.(type) {
	case string:
		return strings.ReplaceAll(x, "\x00", " ")
	case []any:
		for i := range x {
			x[i] = semNulos(x[i])
		}
	case map[string]any:
		for k := range x {
			x[k] = semNulos(x[k])
		}
	}
	return v
}

func subDe(ligado bool) string {
	if ligado {
		return ""
	}
	return subDesativados
}

func docConhecimento(k store.Knowledge) documento {
	d := documento{
		IDExterno: store.RagConhecimento + ":" + k.ID,
		Titulo:    corta(k.Title, maxTitulo),
		Texto: texto("", k.Title, "Quando: ", k.Trigger, "Palavras-chave: ", strings.Join(k.Tags, ", "),
			"Técnica: ", k.Technique),
		Categorias: categorias(store.RagConhecimento, k.Domain, append([]string{k.Category}, k.Tags...)...),
		Metadados:  map[string]any{"severidade": k.Severity, "origem": k.Source, "dominio": k.Domain, "registro": registro(k)},
		Subcolecao: subDe(k.Enabled),
	}
	if u := strings.TrimSpace(k.SourceURL); u != "" {
		d.FonteURL = &u
	}
	return d
}

// docExperiencia: Examples[].Evidence não entra no texto buscável (veio do alvo); fica só
// no registro.
func docExperiencia(e store.Experience) documento {
	linhas := []string{"", e.Title, "Quando: ", e.Trigger, "Palavras-chave: ", strings.Join(e.Tags, ", "),
		"Técnica: ", e.Technique, "Por quê: ", e.Why}
	for _, x := range e.Examples {
		linhas = append(linhas, "Exemplo: ", x.Hypothesis, "Por quê: ", x.Why)
	}
	return documento{
		IDExterno:  store.RagExperiencia + ":" + e.ID,
		Titulo:     corta(e.Title, maxTitulo),
		Texto:      texto(linhas...),
		Categorias: categorias(store.RagExperiencia, e.Domain, append([]string{e.Category}, e.Tags...)...),
		Metadados: map[string]any{"severidade": e.Severity, "origem": e.Source, "dominio": e.Domain,
			"vezes": e.TimesSeen, "registro": registro(e)},
		Subcolecao: subDe(e.Enabled),
	}
}

func docFato(f store.Fact) documento {
	return documento{
		IDExterno:  store.IDMissao(store.RagFato, f.TaskID, f.ID),
		Titulo:     corta(f.Summary, maxTitulo),
		Texto:      texto("Alvo: ", f.Target, "", f.Summary, "", f.Detail),
		Subcolecao: prefixoMissao + f.TaskID,
		Categorias: []string{store.RagFato},
		Metadados:  map[string]any{"alvo": corta(f.Target, 500), "confianca": f.Confidence, "quando": f.Time},
	}
}

// docAchado: a evidência bruta fica de FORA (texto do alvo); o detalhe entra.
func docAchado(f store.Finding) documento {
	return documento{
		IDExterno:  store.IDMissao(store.RagAchado, f.TaskID, f.ID),
		Titulo:     corta(f.Title, maxTitulo),
		Texto:      texto("Alvo: ", f.Target, "", f.Title, "", f.Detail),
		Subcolecao: prefixoMissao + f.TaskID,
		Categorias: []string{store.RagAchado},
		Metadados:  map[string]any{"alvo": corta(f.Target, 500), "severidade": f.Severity, "quando": f.Time},
	}
}

func docIntel(it intel.Item) documento {
	d := documento{
		IDExterno: intel.IDExterno(it),
		Titulo:    corta(it.Title, maxTitulo),
		Texto: texto("", it.Title, "CVEs: ", strings.Join(it.CVEs, ", "), "", it.Summary,
			"Fonte: ", it.Source, "Palavras-chave: ", strings.Join(it.Tags, ", ")),
		Categorias: []string{intel.Categoria(it)},
		Metadados:  map[string]any{"cves": it.CVEs, "publicado": it.Published, "fonte": it.Source, "registro": registro(it)},
	}
	if u := strings.TrimSpace(it.URL); u != "" {
		d.FonteURL = &u
	}
	return d
}
