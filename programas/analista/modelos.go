package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

var catalogoAnthropic = []struct{ id, descr string }{
	{"claude-mythos-5-2", "Mythos 5.2 — o mais capaz"},
	{"claude-mythos-5-1", "Mythos 5.1"},
	{"claude-fable-5-2", "Fable 5.2"},
	{"claude-fable-5-1", "Fable 5.1"},
	{"claude-opus-5-5", "Opus 5.5"},
	{"claude-sonnet-5-5", "Sonnet 5.5 — equilíbrio de custo"},
	{"claude-haiku-5-5", "Haiku 5.5 — o mais rápido e barato"},
}

type ModeloDisponivel struct {
	ID    string `json:"id"`
	Fonte string `json:"fonte"`
	Descr string `json:"descr,omitempty"`
}

func urlDeListagem(b Backend) (string, string, error) {
	u := strings.TrimRight(b.URL, "/")
	switch {
	case strings.HasSuffix(u, "/chat/completions"):
		return strings.TrimSuffix(u, "/chat/completions") + "/models", "openai", nil
	case strings.HasSuffix(u, "/api/chat"), strings.HasSuffix(u, "/api/generate"):
		return u[:strings.LastIndex(u, "/api/")] + "/api/tags", "ollama", nil
	case strings.HasSuffix(u, "/run"):
		return strings.TrimSuffix(u, "/run") + "/v1/models", "openai", nil
	}
	return "", "", fmt.Errorf("não sei listar modelos de %s (esperado …/chat/completions ou …/api/chat)", b.URL)
}

func listarModelos(ctx context.Context, cfg *Config, nomeBackend string) ([]ModeloDisponivel, error) {
	b, ok := cfg.Backends[nomeBackend]
	if !ok {
		return nil, fmt.Errorf("backend %q não está em `backends`", nomeBackend)
	}
	if b.Tipo != "http" {
		return nil, fmt.Errorf("backend %q é %q: só backend http lista modelos", nomeBackend, b.Tipo)
	}
	alvo, dialeto, err := urlDeListagem(b)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", alvo, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range b.Headers {
		if !strings.EqualFold(k, "Content-Type") {
			req.Header.Set(k, expandirEnv(v))
		}
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", alvo, err)
	}
	defer res.Body.Close()
	corpo, _ := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if res.StatusCode >= 400 {
		return nil, fmt.Errorf("%s devolveu HTTP %d: %s", alvo, res.StatusCode, primeirasLinhas(string(corpo), 2))
	}
	var doc struct {
		Data   []struct{ ID string }   `json:"data"`
		Models []struct{ Name string } `json:"models"`
	}
	if err := json.Unmarshal(corpo, &doc); err != nil {
		return nil, fmt.Errorf("%s não devolveu JSON de modelos: %w", alvo, err)
	}
	vistos := map[string]bool{}
	var out []ModeloDisponivel
	add := func(m ModeloDisponivel) {
		if m.ID != "" && !vistos[m.ID] {
			vistos[m.ID] = true
			out = append(out, m)
		}
	}
	ponteClaude := false
	for _, d := range doc.Data {
		add(ModeloDisponivel{ID: d.ID, Fonte: "backend"})
		if d.ID == "claude-code" || d.ID == "opus" || d.ID == "sonnet" {
			ponteClaude = true
		}
	}
	for _, m := range doc.Models {
		add(ModeloDisponivel{ID: m.Name, Fonte: "backend"})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if ponteClaude && dialeto == "openai" {
		var cat []ModeloDisponivel
		for _, c := range catalogoAnthropic {
			if !vistos[c.id] {
				vistos[c.id] = true
				cat = append(cat, ModeloDisponivel{ID: c.id, Fonte: "catalogo-anthropic", Descr: c.descr})
			}
		}
		out = append(cat, out...)
	}
	return out, nil
}
