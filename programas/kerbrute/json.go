package main

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const toolName = "kerbrute"

type ev map[string]any

var (
	jsonOut     bool
	jsonMu      sync.Mutex
	jsonEnc     *json.Encoder
	jsonBuf     *bufio.Writer
	jsonN       int
	jsonStart   time.Time
	jsonStarted bool
	jsonEnded   bool
	netErrs     int
	netErrSeen  bool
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
	jsonBuf.Flush()
}

func emitBegin(argv []string) {
	if !jsonOut {
		return
	}
	jsonBuf = bufio.NewWriter(os.Stdout)
	jsonEnc = json.NewEncoder(jsonBuf)
	jsonStart = time.Now()
	if argv == nil {
		argv = []string{}
	}
	emit("begin", ev{"v": 1, "argv": argv, "start": jsonStart.UTC().Format(time.RFC3339)})
	jsonStarted = true
}

func emitEnd(ok bool, errMsg string) {
	if !jsonOut || !jsonStarted {
		return
	}
	jsonMu.Lock()
	if jsonEnded {
		jsonMu.Unlock()
		return
	}
	jsonEnded = true
	n, ne := jsonN, netErrs
	jsonMu.Unlock()

	f := ev{"ok": ok, "count": n, "dur_ms": time.Since(jsonStart).Milliseconds()}
	if errMsg != "" {
		f["err"] = errMsg
	}
	if ne > 0 {
		f["net_err"] = ne
	}
	emit("end", f)
}

func noteNetErr(dc string, err error) {
	if !jsonOut {
		return
	}
	jsonMu.Lock()
	netErrs++
	first := !netErrSeen
	netErrSeen = true
	jsonMu.Unlock()
	if first {
		emit("log", ev{
			"lvl": "warn",
			"msg": "erro de rede falando com o KDC " + dc + ": " + err.Error() +
				" (resultado vazio pode ser falta de contato, não ausência de contas)",
		})
	}
}

func splitDC(dc string) (string, int) {
	if !strings.Contains(dc, ":") {
		return dc, 88
	}
	h, p, err := net.SplitHostPort(dc)
	if err != nil {
		return dc, 0
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		return h, 0
	}
	return h, n
}

func emitUser(c *config, user string, r krbResult) {
	if !jsonOut {
		return
	}
	state := "enabled"
	switch {
	case r.asrepRoast:
		state = "asrep"
	case r.disabled:
		state = "disabled"
	}
	emit("user", ev{
		"user":   user,
		"domain": c.domain,
		"source": toolName,
		"valid":  true,
		"state":  state,
	})
	if !r.asrepRoast {
		return
	}
	f := ev{
		"ftype":  "asrep-roastable",
		"sev":    "high",
		"title":  "conta sem pré-autenticação Kerberos: " + user,
		"detail": "o AS-REQ sem pré-auth devolveu AS-REP: dá para pedir o hash AS-REP e quebrá-lo offline",
	}
	host, port := splitDC(c.dc)
	if host != "" {
		f["host"] = host
	}
	if port > 0 {
		f["port"] = port
	}
	emit("finding", f)
}

func emitCred(c *config, user, pass string, r krbResult) {
	if !jsonOut {
		return
	}
	f := ev{
		"user":   user,
		"secret": pass,
		"type":   "password",
		"domain": c.domain,
		"valid":  true,
	}
	if host, _ := splitDC(c.dc); host != "" {
		f["target"] = host
	}
	if r.expired {
		f["expired"] = true
	}
	emit("cred", f)
}
