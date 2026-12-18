package llm

import (
	"encoding/json"
	"testing"
)

const (
	bar = "｜"
	und = "▁"
)

func dsmlTok(s string) string { return "<" + bar + s + bar + ">" }

func TestExtractDSMLDeepSeek(t *testing.T) {
	content := "vou planejar\n" +
		dsmlTok("tool"+und+"calls"+und+"begin") +
		dsmlTok("tool"+und+"call"+und+"begin") + "function" + dsmlTok("tool"+und+"sep") + "set_plan\n" +
		"```json\n{\"steps\":[{\"text\":\"testar JWT\",\"status\":\"todo\"}],\"ready\":[1],\"mission_complete\":false}\n```" +
		dsmlTok("tool"+und+"call"+und+"end") +
		dsmlTok("tool"+und+"calls"+und+"end")
	calls := ExtractToolCalls(content)
	if len(calls) != 1 || calls[0].Function.Name != "set_plan" {
		t.Fatalf("esperava 1 set_plan via DSML, veio %+v", calls)
	}
	var out struct {
		Steps []struct{ Text, Status string } `json:"steps"`
		Ready []int                           `json:"ready"`
	}
	if err := json.Unmarshal([]byte(calls[0].Function.Arguments), &out); err != nil {
		t.Fatalf("args DSML não desserializa: %v (%q)", err, calls[0].Function.Arguments)
	}
	if len(out.Steps) != 1 || out.Steps[0].Text != "testar JWT" || len(out.Ready) != 1 {
		t.Errorf("args DSML malformado: %+v / %v", out.Steps, out.Ready)
	}
}

func TestExtractDSMLTwoCalls(t *testing.T) {
	one := dsmlTok("tool"+und+"call"+und+"begin") + "function" + dsmlTok("tool"+und+"sep") + "bash\n```json\n{\"command\":\"id\"}\n```" + dsmlTok("tool"+und+"call"+und+"end")
	two := dsmlTok("tool"+und+"call"+und+"begin") + "function" + dsmlTok("tool"+und+"sep") + "record_fact\n```json\n{\"summary\":\"ok\"}\n```" + dsmlTok("tool"+und+"call"+und+"end")
	content := dsmlTok("tool"+und+"calls"+und+"begin") + one + two + dsmlTok("tool"+und+"calls"+und+"end")
	calls := ExtractToolCalls(content)
	if len(calls) != 2 || calls[0].Function.Name != "bash" || calls[1].Function.Name != "record_fact" {
		t.Fatalf("esperava bash+record_fact, veio %+v", calls)
	}
}

func TestExtractDSMLStripFallsBackToInvoke(t *testing.T) {
	content := dsmlTok("tool"+und+"calls"+und+"begin") +
		"\n<invoke name=\"bash\">\n<parameter name=\"command\">whoami</parameter>\n</invoke>\n" +
		dsmlTok("tool"+und+"calls"+und+"end")
	calls := ExtractToolCalls(content)
	if len(calls) != 1 || calls[0].Function.Name != "bash" {
		t.Fatalf("esperava bash via fallback de strip DSML→invoke, veio %+v", calls)
	}
	var args map[string]any
	_ = json.Unmarshal([]byte(calls[0].Function.Arguments), &args)
	if args["command"] != "whoami" {
		t.Errorf("command = %v", args["command"])
	}
}

func TestExtractMangledJSONArrayInProse(t *testing.T) {
	content := "Claro, aqui estão as chamadas: [{\"name\":\"bash\",\"arguments\":{\"command\":\"ls\"}}] — pronto."
	calls := ExtractToolCalls(content)
	if len(calls) != 1 || calls[0].Function.Name != "bash" {
		t.Fatalf("esperava bash via array mangled, veio %+v", calls)
	}
}

func TestExtractMangledToolCallsWrapperInProse(t *testing.T) {
	content := "resultado:\n{\"tool_calls\":[{\"name\":\"record_fact\",\"arguments\":{\"summary\":\"x\"}}]}\nfim"
	calls := ExtractToolCalls(content)
	if len(calls) != 1 || calls[0].Function.Name != "record_fact" {
		t.Fatalf("esperava record_fact via wrapper mangled, veio %+v", calls)
	}
}

func TestExtractNoFalsePositiveOnProseWithJSONObject(t *testing.T) {
	content := "A resposta do servidor foi {\"status\":\"ok\",\"id\":42}. Hipótese refutada."
	if calls := ExtractToolCalls(content); calls != nil {
		t.Errorf("prosa com objeto JSON comum não deveria virar tool_calls: %+v", calls)
	}
}
