package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"testing"
)

func capturarJSON(t *testing.T, f func()) []evt {
	t.Helper()
	var b bytes.Buffer
	jsonOut, jsonW = true, bufio.NewWriter(&b)
	jsonEnc = json.NewEncoder(jsonW)
	defer func() { jsonOut, jsonW, jsonEnc, jsonN = false, nil, nil, 0 }()
	f()
	jsonW.Flush()
	var out []evt
	for d := json.NewDecoder(&b); d.More(); {
		var e evt
		if err := d.Decode(&e); err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}
