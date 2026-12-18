package tool

import (
	"encoding/json"
	"io"
	"testing"
)

func TestRequestBody(t *testing.T) {
	read := func(r io.Reader) string {
		if r == nil {
			return ""
		}
		b, _ := io.ReadAll(r)
		return string(b)
	}

	for _, raw := range []json.RawMessage{nil, json.RawMessage(``), json.RawMessage(`null`), json.RawMessage(`  `)} {
		r, ct, err := requestBody(raw)
		if err != nil || r != nil || ct != "" {
			t.Fatalf("body vazio/null deveria dar (nil,\"\",nil); raw=%q got r=%v ct=%q err=%v", raw, r, ct, err)
		}
	}

	r, ct, err := requestBody(json.RawMessage(`"a=1&b=2"`))
	if err != nil || read(r) != "a=1&b=2" || ct != "" {
		t.Fatalf("string: got body=%q ct=%q err=%v", read(r), ct, err)
	}

	r, ct, err = requestBody(json.RawMessage(`{"url":"http://2130706433:8090/"}`))
	if err != nil || read(r) != `{"url":"http://2130706433:8090/"}` || ct != "application/json" {
		t.Fatalf("objeto: got body=%q ct=%q err=%v", read(r), ct, err)
	}

	r, ct, err = requestBody(json.RawMessage(`[1,2,3]`))
	if err != nil || read(r) != `[1,2,3]` || ct != "application/json" {
		t.Fatalf("array: got body=%q ct=%q err=%v", read(r), ct, err)
	}

	var a httpArgs
	if err := json.Unmarshal([]byte(`{"url":"http://x/","method":"POST","body":{"url":"http://y/"}}`), &a); err != nil {
		t.Fatalf("unmarshal de httpArgs com body objeto NÃO pode falhar: %v", err)
	}
	r, ct, err = requestBody(a.Body)
	if err != nil || read(r) != `{"url":"http://y/"}` || ct != "application/json" {
		t.Fatalf("httpArgs.Body objeto: got body=%q ct=%q err=%v", read(r), ct, err)
	}
}
