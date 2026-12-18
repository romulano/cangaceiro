package main

import (
	"bufio"
	"encoding/json"
	"os"
	"sync"
	"time"
	"unicode/utf8"
)

const toolName = "redisprobe"

type ev map[string]any

var (
	jsonOut   bool
	jsonMu    sync.Mutex
	jsonBuf   *bufio.Writer
	jsonEnc   *json.Encoder
	jsonN     int
	jsonBegun bool
	jsonStart time.Time
	jsonEnd   sync.Once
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
	if jsonEnc == nil {
		return
	}
	if kind != "begin" && kind != "end" && kind != "log" {
		jsonN++
	}
	jsonEnc.Encode(fields)
	jsonBuf.Flush()
}

func emitBegin(argv []string) {
	if !jsonOut {
		return
	}
	jsonMu.Lock()
	jsonStart = time.Now()
	jsonBuf = bufio.NewWriter(os.Stdout)
	jsonEnc = json.NewEncoder(jsonBuf)
	jsonBegun = true
	jsonMu.Unlock()
	emit("begin", ev{
		"v":     1,
		"argv":  argv,
		"start": jsonStart.UTC().Format(time.RFC3339),
	})
}

func finish(ok bool, errMsg string) {
	if !jsonOut || !jsonBegun {
		return
	}
	jsonEnd.Do(func() {
		jsonMu.Lock()
		n := jsonN
		start := jsonStart
		jsonMu.Unlock()
		f := ev{
			"ok":     ok,
			"count":  n,
			"dur_ms": int(time.Since(start).Milliseconds()),
		}
		if errMsg != "" {
			f["err"] = errMsg
		}
		emit("end", f)
	})
}

func emitLog(lvl, msg string) {
	if !jsonOut {
		return
	}
	emit("log", ev{"msg": msg, "lvl": lvl})
}

func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	for max > 0 && !utf8.RuneStart(s[max]) {
		max--
	}
	return s[:max]
}
