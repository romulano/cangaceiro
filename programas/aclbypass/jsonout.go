package main

import (
	"bufio"
	"encoding/json"
	"sync"
)

type evt map[string]any

var (
	jsonOut bool
	jsonMu  sync.Mutex
	jsonW   *bufio.Writer
	jsonEnc *json.Encoder
	jsonN   int
)

func emit(kind string, fields evt) {
	if !jsonOut {
		return
	}
	if fields == nil {
		fields = evt{}
	}
	fields["kind"] = kind
	fields["tool"] = toolName
	jsonMu.Lock()
	defer jsonMu.Unlock()
	switch kind {
	case "begin", "end", "log", "aclctl":
	default:
		jsonN++
	}
	jsonEnc.Encode(fields)
	jsonW.Flush()
}

func jsonCount() int {
	jsonMu.Lock()
	defer jsonMu.Unlock()
	return jsonN
}
