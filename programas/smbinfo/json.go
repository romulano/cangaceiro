package main

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

const toolName = "smbinfo"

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
	netErrStage = map[string]bool{}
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

func noteHostErr(host, stage string, err error) {
	if !jsonOut {
		return
	}
	jsonMu.Lock()
	netErrs++
	first := !netErrStage[stage]
	netErrStage[stage] = true
	jsonMu.Unlock()
	if !first {
		return
	}
	msg := stage + " falhou em " + host
	if err != nil {
		msg += ": " + err.Error()
	}
	emit("log", ev{"lvl": "warn", "msg": msg})
}

func splitTarget(target string) (string, int) {
	h, p, err := net.SplitHostPort(target)
	if err != nil {
		return target, 445
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		return h, 0
	}
	return h, n
}

func emitHost(target string, signing bool, ch *challenge) {
	if !jsonOut {
		return
	}
	f := ev{"signing": signing, "source": toolName}
	if ip, _ := splitTarget(target); ip != "" {
		f["ip"] = ip
	}
	if ch.netbiosComputer != "" {
		f["name"] = ch.netbiosComputer
		f["netbios"] = ch.netbiosComputer
	}
	switch {
	case ch.dnsDomain != "":
		f["domain"] = ch.dnsDomain
	case ch.netbiosDomain != "":
		f["domain"] = ch.netbiosDomain
	}
	if ch.osVersion != "" {
		f["os"] = "Windows " + osFriendly(ch.osVersion)
	}
	emit("host", f)
}

func emitNullAuth(target string) {
	if !jsonOut {
		return
	}
	f := ev{
		"ftype":  "smb-null",
		"sev":    "med",
		"title":  "Null Auth permitido",
		"detail": "sessão SMB anônima (usuário e senha vazios) aceita pelo alvo",
	}
	host, port := splitTarget(target)
	if host != "" {
		f["host"] = host
	}
	if port > 0 {
		f["port"] = port
	}
	emit("finding", f)
}

func emitCred(target, user, secret, kind, domain string, admin, expired bool) {
	if !jsonOut {
		return
	}
	ctype := "password"
	if kind == "hash" {
		ctype = "nthash"
	}
	f := ev{"user": user, "type": ctype, "valid": true}
	if secret != "" {
		f["secret"] = secret
	}
	if domain != "" {
		f["domain"] = domain
	}
	if ip, _ := splitTarget(target); ip != "" {
		f["target"] = ip
	}
	if admin {
		f["admin"] = true
	}
	if expired {
		f["expired"] = true
	}
	emit("cred", f)
}
