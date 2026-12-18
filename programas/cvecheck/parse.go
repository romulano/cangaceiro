package main

import (
	"encoding/json"
	"strings"
)

type linhaEvento struct {
	kind    string
	host    string
	service string
	banner  string
	port    int
}

func parseLinha(b []byte) (linhaEvento, bool) {
	s := strings.TrimSpace(string(b))
	if len(s) < 2 || s[0] != '{' {
		return linhaEvento{}, false
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return linhaEvento{}, false
	}
	e := linhaEvento{
		kind:    str(m, "kind"),
		host:    firstNonEmpty(str(m, "host"), str(m, "ip")),
		service: str(m, "service"),
		banner:  str(m, "banner"),
		port:    intOf(m, "port"),
	}
	if e.kind == "" {
		return linhaEvento{}, false
	}
	return e, true
}

func str(m map[string]any, k string) string {
	if v, ok := m[k].(string); ok {
		return v
	}
	return ""
}

func intOf(m map[string]any, k string) int {
	if f, ok := m[k].(float64); ok {
		return int(f)
	}
	return 0
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
