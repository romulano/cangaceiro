package main

import (
	"os"
	"path/filepath"
	"strings"
)

func resolverToken(flagToken string) string {
	if flagToken != "" {
		return flagToken
	}
	if t, ok := os.LookupEnv("BRIDGE_TOKEN"); ok {
		return t
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	b, err := os.ReadFile(filepath.Join(home, ".llm-browser-bridge", "token"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
