package main

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

const toolName = "flasksigcrack"

type ev map[string]any

var (
	jsonOut   bool
	jsonMu    sync.Mutex
	jsonEnc   *json.Encoder
	jsonN     int
	jsonBegun bool
	jsonEnded bool
	jsonStart time.Time
)

func emit(kind string, fields ev) {
	if !jsonOut {
		return
	}
	if fields == nil {
		fields = ev{}
	}
	fields["kind"] = kind
	fields["tool"] = toolName
	jsonMu.Lock()
	defer jsonMu.Unlock()
	if kind != "begin" && kind != "end" && kind != "log" {
		jsonN++
	}
	jsonEnc.Encode(fields)
}

func jsonBegin(argv []string) {
	if !jsonOut {
		return
	}
	jsonEnc = json.NewEncoder(os.Stdout)
	jsonStart = time.Now()
	jsonBegun = true
	emit("begin", ev{"v": 1, "argv": argv, "start": jsonStart.UTC().Format(time.RFC3339)})
}

func jsonEnd(ok bool, errMsg string) {
	if !jsonOut || !jsonBegun {
		return
	}
	jsonMu.Lock()
	if jsonEnded {
		jsonMu.Unlock()
		return
	}
	jsonEnded = true
	n := jsonN
	jsonMu.Unlock()
	f := ev{"ok": ok, "count": n, "dur_ms": time.Since(jsonStart).Milliseconds()}
	if errMsg != "" {
		f["err"] = errMsg
	}
	emit("end", f)
}
