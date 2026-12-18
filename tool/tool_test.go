package tool

import (
	"context"
	"encoding/json"
	"testing"
)

type stubTool struct{ name string }

func (s stubTool) Name() string                                         { return s.name }
func (s stubTool) Description() string                                  { return "stub" }
func (s stubTool) Schema() json.RawMessage                              { return json.RawMessage(`{"type":"object"}`) }
func (s stubTool) Run(context.Context, json.RawMessage) (string, error) { return "ok", nil }

func TestRegistryGetTolerante(t *testing.T) {
	r := NewRegistry()
	r.Add(stubTool{name: "browser"})
	r.Add(stubTool{name: "http_request"})

	casos := []struct {
		in   string
		want string
	}{
		{"browser", "browser"},
		{"Browser", "browser"},
		{"  browser ", "browser"},
		{"functions.browser", "browser"},
		{"HTTP_REQUEST", "http_request"},
		{"etc_hosts", ""},
	}
	for _, c := range casos {
		got, ok := r.Get(c.in)
		if c.want == "" {
			if ok {
				t.Errorf("Get(%q): não deveria achar, achou %q", c.in, got.Name())
			}
			continue
		}
		if !ok || got.Name() != c.want {
			t.Errorf("Get(%q): esperava %q, veio ok=%v name=%v", c.in, c.want, ok, got)
		}
	}
}
