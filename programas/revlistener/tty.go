package main

import (
	"os"
	"os/exec"
	"strings"
)

var ttySaved string

var ttyChecked, ttyIs bool

func isTerminal(fd uintptr) bool {
	if ttyChecked {
		return ttyIs
	}
	ttyChecked = true
	if fi, err := os.Stdin.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		ttyIs = false
		return false
	}
	if _, err := sttyCapture("-g"); err != nil {
		ttyIs = false
		return false
	}
	ttyIs = true
	return true
}

func sttyCapture(args ...string) (string, error) {
	cmd := exec.Command("stty", args...)
	cmd.Stdin = os.Stdin
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

func sttyRun(args ...string) {
	cmd := exec.Command("stty", args...)
	cmd.Stdin = os.Stdin
	cmd.Run()
}

func setRaw(on bool) {
	if !isTerminal(os.Stdin.Fd()) {
		return
	}
	if on {
		if ttySaved == "" {
			if s, err := sttyCapture("-g"); err == nil {
				ttySaved = s
			}
		}
		sttyRun("raw", "-echo")
		return
	}
	if ttySaved != "" {
		sttyRun(ttySaved)
	} else {
		sttyRun("sane")
	}
}
