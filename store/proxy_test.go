package store

import (
	"strings"
	"testing"
)

func TestRedactProxyURLFailClosed(t *testing.T) {
	cases := []struct {
		name, raw, leak, want string
	}{
		{"normal", "socks5://alice:s3nha@1.2.3.4:1080", "s3nha", "socks5://alice:***@1.2.3.4:1080"},
		{"percent-invalido-parse-falha", "socks5://alice:p%ss@1.2.3.4:1080", "p%ss", "socks5://alice:***@1.2.3.4:1080"},
		{"percent-2", "http://op:100%secret@h.example:8080", "100%secret", "http://op:***@h.example:8080"},
		{"arroba-na-senha", "socks5://u:p@ss@1.2.3.4:1080", "p@ss", "socks5://u:***@1.2.3.4:1080"},
	}
	for _, c := range cases {
		got := RedactProxyURL(c.raw)
		if strings.Contains(got, c.leak) {
			t.Errorf("%s: a senha VAZOU em %q (contém %q)", c.name, got, c.leak)
		}
		if got != c.want {
			t.Errorf("%s: esperava %q, veio %q", c.name, c.want, got)
		}
	}
}

func TestRedactProxyURLNoUserinfo(t *testing.T) {
	for _, raw := range []string{"socks5://1.2.3.4:1080", "http://host.example:8080/path", ""} {
		if got := RedactProxyURL(raw); got != raw {
			t.Errorf("sem userinfo deveria ficar inalterado: %q → %q", raw, got)
		}
	}
}
