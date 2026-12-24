package main

import (
	"bufio"
	"encoding/json"
	"os"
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

func setupJSON(on bool) {
	jsonOut = on
	if on {
		jsonW = bufio.NewWriter(os.Stdout)
		jsonEnc = json.NewEncoder(jsonW)
	}
}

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
	if kind != "begin" && kind != "end" && kind != "log" {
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

func flushJSON() {
	if jsonW != nil {
		jsonMu.Lock()
		jsonW.Flush()
		jsonMu.Unlock()
	}
}
