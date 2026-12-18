package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestListarModelosDoHermesTrazOCatalogo(t *testing.T) {
	var auth string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		if r.URL.Path != "/v1/models" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"claude-code"},{"id":"opus"},{"id":"sonnet"},{"id":"haiku"}]}`))
	}))
	defer s.Close()
	t.Setenv("VW_TOKEN_TESTE", "tok-123")
	c := ConfigPadrao()
	b := c.Backends["hermes"]
	b.URL = s.URL + "/v1/chat/completions"
	b.Headers = map[string]string{"Authorization": "Bearer {{env:VW_TOKEN_TESTE}}"}
	c.Backends["hermes"] = b
	ms, err := listarModelos(context.Background(), c, "hermes")
	if err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer tok-123" {
		t.Errorf("a chave do backend tem de ir na listagem: %q", auth)
	}
	if len(ms) < 7 || ms[0].ID != "claude-mythos-5-2" || ms[0].Fonte != "catalogo-anthropic" {
		t.Fatalf("ponte para o Claude: catálogo completo primeiro, Mythos 5.2 no topo: %+v", ms)
	}
	tem := map[string]bool{}
	for _, m := range ms {
		tem[m.ID] = true
	}
	for _, quer := range []string{"claude-mythos-5-1", "claude-opus-5-5", "opus", "haiku"} {
		if !tem[quer] {
			t.Errorf("faltou %s", quer)
		}
	}
}

func TestListarModelosDoOllama(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/tags" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"models":[{"name":"qwen2.5-coder:14b"},{"name":"llama3:8b"}]}`))
	}))
	defer s.Close()
	c := ConfigPadrao()
	b := c.Backends["ollama"]
	b.URL = s.URL + "/api/chat"
	c.Backends["ollama"] = b
	ms, err := listarModelos(context.Background(), c, "ollama")
	if err != nil || len(ms) != 2 || ms[0].Fonte != "backend" {
		t.Fatalf("ollama lista o que tem instalado, sem catálogo da Anthropic: %+v %v", ms, err)
	}
}
