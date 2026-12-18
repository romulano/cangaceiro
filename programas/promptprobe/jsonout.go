package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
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

func jsonLigar() {
	jsonW = bufio.NewWriter(os.Stdout)
	jsonEnc = json.NewEncoder(jsonW)
	texto = io.Discard
}

var texto io.Writer = os.Stdout

func pf(f string, a ...any) { fmt.Fprintf(texto, f, a...) }
func pl(a ...any)           { fmt.Fprintln(texto, a...) }
func pr(a ...any)           { fmt.Fprint(texto, a...) }

func emit(kind string, fields evt) {
	if !jsonOut || jsonEnc == nil {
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

func jsonFlush() {
	jsonMu.Lock()
	defer jsonMu.Unlock()
	if jsonW != nil {
		jsonW.Flush()
	}
}
