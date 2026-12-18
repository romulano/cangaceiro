package llm

import (
	"encoding/json"
	"testing"
)

func TestExtractFencedToolCalls(t *testing.T) {
	content := "entendido\n```tool_calls\n[{\"name\": \"record_fact\", \"arguments\": {\"summary\": \"porta aberta\", \"confidence\": \"observed\"}}]\n```"
	calls := ExtractToolCalls(content)
	if len(calls) != 1 {
		t.Fatalf("esperava 1 chamada, veio %d", len(calls))
	}
	if calls[0].Function.Name != "record_fact" {
		t.Errorf("nome = %q", calls[0].Function.Name)
	}
	var args map[string]any
	if err := json.Unmarshal([]byte(calls[0].Function.Arguments), &args); err != nil {
		t.Fatalf("arguments não é JSON válido: %v (%q)", err, calls[0].Function.Arguments)
	}
	if args["summary"] != "porta aberta" {
		t.Errorf("summary = %v", args["summary"])
	}
}

func TestExtractToolCallsObjectForm(t *testing.T) {
	content := "```json\n{\"tool_calls\":[{\"name\":\"bash\",\"arguments\":{\"command\":\"id\"}}]}\n```"
	calls := ExtractToolCalls(content)
	if len(calls) != 1 || calls[0].Function.Name != "bash" {
		t.Fatalf("falhou: %+v", calls)
	}
}

func TestExtractToolCallsNoneOnProse(t *testing.T) {
	if calls := ExtractToolCalls("Terminei a análise. A porta está aberta."); calls != nil {
		t.Errorf("texto comum não deveria virar tool_calls: %+v", calls)
	}
}

func TestExtractNotholyUnclosedArray(t *testing.T) {
	content := "```tool_calls\n[{\"name\": \"set_plan\", \"arguments\": {\"steps\": [" +
		"{\"text\": \"h1 recon\", \"test\": \"curl -si https://alvo/\", \"status\": \"todo\"}, " +
		"{\"text\": \"h2 authz/IDOR\", \"test\": \"GET /api/users/2 com token leigo\", \"status\": \"todo\"}" +
		"], \"ready\": [0, 1]}}\n```"
	calls := ExtractToolCalls(content)
	if len(calls) != 1 || calls[0].Function.Name != "set_plan" {
		t.Fatalf("esperava 1 set_plan recuperado do array sem ']'; veio %+v", calls)
	}
	var out struct {
		Steps []struct {
			Text, Status string
		} `json:"steps"`
		Ready []int `json:"ready"`
	}
	if err := json.Unmarshal([]byte(calls[0].Function.Arguments), &out); err != nil {
		t.Fatalf("arguments do set_plan não é JSON válido: %v (%q)", err, calls[0].Function.Arguments)
	}
	if len(out.Steps) != 2 || len(out.Ready) != 2 {
		t.Fatalf("esperava 2 steps e 2 ready; veio steps=%d ready=%v", len(out.Steps), out.Ready)
	}
}

func TestExtractXMLInvoke(t *testing.T) {
	content := "vou verificar o cookie\n<invoke name=\"bash\">\n<parameter name=\"command\">curl -si http://192.168.56.42/ | head</parameter>\n</invoke>"
	calls := ExtractToolCalls(content)
	if len(calls) != 1 || calls[0].Function.Name != "bash" {
		t.Fatalf("esperava 1 bash, veio %+v", calls)
	}
	var args map[string]any
	if err := json.Unmarshal([]byte(calls[0].Function.Arguments), &args); err != nil {
		t.Fatalf("arguments inválido: %v (%q)", err, calls[0].Function.Arguments)
	}
	if args["command"] != "curl -si http://192.168.56.42/ | head" {
		t.Errorf("command = %v", args["command"])
	}
}

func TestExtractXMLSetPlanArrayStaysArray(t *testing.T) {
	content := `<invoke name="set_plan">
<parameter name="steps">[{"text":"forjar cookie admin","test":"base64","status":"todo"}]</parameter>
<parameter name="ready">[1]</parameter>
<parameter name="mission_complete">false</parameter>
</invoke>`
	calls := ExtractToolCalls(content)
	if len(calls) != 1 || calls[0].Function.Name != "set_plan" {
		t.Fatalf("esperava set_plan, veio %+v", calls)
	}
	var out struct {
		Steps []struct {
			Text, Test, Status string
		} `json:"steps"`
		Ready           []int `json:"ready"`
		MissionComplete bool  `json:"mission_complete"`
	}
	if err := json.Unmarshal([]byte(calls[0].Function.Arguments), &out); err != nil {
		t.Fatalf("arguments do set_plan não desserializa: %v (%q)", err, calls[0].Function.Arguments)
	}
	if len(out.Steps) != 1 || out.Steps[0].Text != "forjar cookie admin" || out.Steps[0].Status != "todo" {
		t.Errorf("steps malformado: %+v", out.Steps)
	}
	if len(out.Ready) != 1 || out.Ready[0] != 1 || out.MissionComplete {
		t.Errorf("ready/complete malformado: %+v / %v", out.Ready, out.MissionComplete)
	}
}

func TestMalformedToolFenceNotRecoveredButDetected(t *testing.T) {
	malformed := "```tool_calls\n" +
		`[{"name":"bash","arguments":{"command":"curl -s -X POST http://x/login -d "{\"login\":\"a\"}" | head"}}]` +
		"\n```"
	if calls := ExtractToolCalls(malformed); len(calls) != 0 {
		t.Fatalf("JSON malformado não deveria virar chamada: %+v", calls)
	}
	if !LooksLikeToolCallFence(malformed) {
		t.Errorf("LooksLikeToolCallFence deveria reconhecer a tentativa malformada")
	}
}

func TestLooksLikeToolCallFence(t *testing.T) {
	yes := []string{
		"```tool_calls\n[{\"name\":\"bash\",\"arguments\":{\"command\":\"id\"}}]\n```",
		"```json\n{\"tool_calls\":[{\"name\":\"bash\",\"arguments\":{\"command\":\"id\"}}]}\n```",
		`<invoke name="set_plan"><parameter name="steps">[]</parameter></invoke>`,
		"<｜tool▁calls▁begin｜> algo <｜tool▁calls▁end｜>",
	}
	for _, c := range yes {
		if !LooksLikeToolCallFence(c) {
			t.Errorf("deveria parecer tool_call: %q", c)
		}
	}
	no := []string{
		"",
		"Concluí a análise: o endpoint exige autenticação e não há IDOR.",
		"Resumo final em JSON:\n```json\n{\"status\":\"ok\",\"achados\":3}\n```",
	}
	for _, c := range no {
		if LooksLikeToolCallFence(c) {
			t.Errorf("NÃO deveria parecer tool_call: %q", c)
		}
	}
}
