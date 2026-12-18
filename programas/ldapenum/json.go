package main

import (
	"bufio"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"time"
)

const toolName = "ldapenum"

type ev map[string]any

var adcsHost string

var (
	jsonOut   bool
	jsonMu    sync.Mutex
	jsonEnc   *json.Encoder
	jsonW     *bufio.Writer
	jsonN     int
	jsonStart time.Time
	jsonBegun bool
	jsonDone  bool
)

func jsonBegin(argv []string) {
	jsonW = bufio.NewWriter(os.Stdout)
	jsonEnc = json.NewEncoder(jsonW)
	jsonStart = time.Now()
	jsonOut = true
	jsonMu.Lock()
	jsonBegun = true
	jsonMu.Unlock()
	if argv == nil {
		argv = []string{}
	}
	emit("begin", ev{"v": 1, "argv": argv, "start": jsonStart.UTC().Format(time.RFC3339)})
}

func emit(kind string, fields ev) {
	if !jsonOut {
		return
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

func jsonEnd(ok bool, errMsg string) {
	if !jsonOut {
		return
	}
	jsonMu.Lock()
	if jsonDone || !jsonBegun {
		jsonMu.Unlock()
		return
	}
	jsonDone = true
	n := jsonN
	jsonMu.Unlock()
	f := ev{"ok": ok, "count": n, "dur_ms": int(time.Since(jsonStart).Milliseconds())}
	if errMsg != "" {
		f["err"] = errMsg
	}
	emit("end", f)
}

func emitEntry(e entry, fallbackDomain string) {
	if !jsonOut {
		return
	}
	attrs := make(map[string][]string, len(e.Attrs))
	for k, vs := range e.Attrs {
		cp := make([]string, len(vs))
		for i, v := range vs {
			cp[i] = printable(v)
		}
		attrs[k] = cp
	}
	emit("entry", ev{"dn": e.DN, "attrs": attrs})

	if ehTemplateADCS(e.DN, attrs) {
		avaliarTemplateADCS(e.DN, attrs, adcsHost)
		return
	}

	sam := firstAttr(attrs, "sAMAccountName")
	isComputer := computerEntry(attrs)

	if sam != "" && !isComputer {
		f := ev{"user": sam, "source": toolName}
		if d := entryDomain(e.DN, fallbackDomain); d != "" {
			f["domain"] = d
		}
		emit("user", f)
	}
	if isComputer {
		name := firstAttr(attrs, "dNSHostName")
		osName := firstAttr(attrs, "operatingSystem")
		if name != "" || osName != "" {
			f := ev{"source": toolName}
			if name != "" {
				f["name"] = name
			}
			if osName != "" {
				f["os"] = osName
			}
			emit("host", f)
		}
	}
}

func firstAttr(attrs map[string][]string, name string) string {
	for k, v := range attrs {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

func computerEntry(attrs map[string][]string) bool {
	for k, vs := range attrs {
		if strings.EqualFold(k, "objectClass") {
			for _, v := range vs {
				if strings.EqualFold(v, "computer") {
					return true
				}
			}
		}
	}
	if s := firstAttr(attrs, "sAMAccountName"); strings.HasSuffix(s, "$") {
		return true
	}
	return firstAttr(attrs, "dNSHostName") != ""
}

func entryDomain(dn, fallback string) string {
	var parts []string
	for _, c := range strings.Split(dn, ",") {
		c = strings.TrimSpace(c)
		if len(c) > 3 && strings.EqualFold(c[:3], "DC=") {
			parts = append(parts, c[3:])
		}
	}
	if len(parts) > 0 {
		return strings.Join(parts, ".")
	}
	return fallback
}
