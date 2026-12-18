package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

func camposJSON(corpo string) map[string]string {
	out := map[string]string{}
	var m map[string]any
	if err := json.Unmarshal([]byte(corpo), &m); err != nil {
		return out
	}
	for k, v := range m {
		switch t := v.(type) {
		case string:
			out[k] = t
		case float64:
			out[k] = fmt.Sprintf("%v", t)
		}
	}
	return out
}

func trocarJSON(corpo, campo, valor string) string {
	var m map[string]any
	if err := json.Unmarshal([]byte(corpo), &m); err != nil {
		return corpo
	}
	m[campo] = valor
	b, err := json.Marshal(m)
	if err != nil {
		return corpo
	}
	return string(b)
}

func jsonCorpoValido(s string) bool {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "{") {
		return false
	}
	var m map[string]any
	return json.Unmarshal([]byte(s), &m) == nil
}
