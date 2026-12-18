package agent

import (
	"strings"
	"testing"

	"cangaceiro/llm"
)

func mkCall(name, args string) llm.ToolCall {
	return llm.ToolCall{Type: "function", Function: llm.FunctionCall{Name: name, Arguments: args}}
}

func TestResolveSetPlan_DeepseekTextShadowedByGarbageNativeCall(t *testing.T) {
	native := []llm.ToolCall{mkCall("reasoning", `{"thoughts":"deixa eu pensar"}`)}
	content := "```tool_calls\n" +
		`[{"name":"set_plan","arguments":{"steps":[{"text":"recon inicial","test":"curl -si","status":"todo"}]}}]` +
		"\n```"
	args, ok := resolveSetPlan(native, content)
	if !ok {
		t.Fatalf("esperava recuperar o set_plan do TEXTO apesar da tool_call-lixo; veio ok=false")
	}
	if !strings.Contains(args, `"steps"`) || !strings.Contains(args, "recon inicial") {
		t.Fatalf("args recuperado não é o plano do texto: %s", args)
	}
}

func TestResolveSetPlan_PrefersNativeSetPlan(t *testing.T) {
	native := []llm.ToolCall{mkCall("set_plan", `{"steps":[],"mission_complete":true}`)}
	args, ok := resolveSetPlan(native, "```tool_calls\n[{\"name\":\"set_plan\",\"arguments\":{\"steps\":[1]}}]\n```")
	if !ok || !strings.Contains(args, "mission_complete") {
		t.Fatalf("devia preferir o set_plan NATIVO; ok=%v args=%s", ok, args)
	}
}

func TestResolveSetPlan_NamespacedName(t *testing.T) {
	native := []llm.ToolCall{mkCall("functions.set_plan", `{"steps":[]}`)}
	if _, ok := resolveSetPlan(native, ""); !ok {
		t.Fatalf("devia casar nome com prefixo de namespace (functions.set_plan)")
	}
}

func TestResolveSetPlan_NoPlanAnywhere(t *testing.T) {
	if args, ok := resolveSetPlan(nil, "só uma explicação em prosa, sem nenhum plano."); ok {
		t.Fatalf("não devia achar set_plan onde não há; veio ok=true args=%s", args)
	}
}
