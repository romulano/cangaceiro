package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestChatEnviaCacheKeyECapturaUsage(t *testing.T) {
	var gotKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			PromptCacheKey string `json:"prompt_cache_key"`
		}
		_ = json.Unmarshal(body, &req)
		gotKey = req.PromptCacheKey
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],`+
			`"usage":{"prompt_tokens":1000,"completion_tokens":50,"total_tokens":1050,"prompt_tokens_details":{"cached_tokens":800}}}`)
	}))
	defer srv.Close()

	c := New(srv.URL, "", "m")
	c.Retries = -1

	var got TokenUsage
	var sinkCalled bool
	ctx := WithCacheKey(context.Background(), "missao-42")
	ctx = WithUsageSink(ctx, func(u TokenUsage) { got = u; sinkCalled = true })

	msg, _, err := c.Chat(ctx, []Message{{Role: "user", Content: "oi"}}, nil)
	if err != nil {
		t.Fatalf("Chat erro: %v", err)
	}
	if strings.TrimSpace(msg.Content) != "ok" {
		t.Errorf("conteúdo inesperado: %q", msg.Content)
	}
	if gotKey != "missao-42" {
		t.Errorf("prompt_cache_key não chegou ao request: %q", gotKey)
	}
	if !sinkCalled {
		t.Fatal("sink de usage não foi chamado")
	}
	if got.PromptTokens != 1000 || got.CompletionTokens != 50 || got.PromptTokensDetails.CachedTokens != 800 {
		t.Errorf("usage parseado errado: %+v", got)
	}
}

func TestChatSemCacheKeyOmiteCampo(t *testing.T) {
	var raw string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		raw = string(b)
		io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`)
	}))
	defer srv.Close()

	c := New(srv.URL, "", "m")
	c.Retries = -1
	if _, _, err := c.Chat(context.Background(), []Message{{Role: "user", Content: "oi"}}, nil); err != nil {
		t.Fatalf("Chat erro: %v", err)
	}
	if strings.Contains(raw, "prompt_cache_key") {
		t.Errorf("sem cache key o campo deveria ser omitido (omitempty); body: %s", raw)
	}
}
