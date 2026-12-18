package main

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"sync"
)

var reIPv4 = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
var reApelidoIP = regexp.MustCompile(`<ip\d*>`)

type Mascara struct {
	mu      sync.Mutex
	ipPara  map[string]string
	apelido map[string]string
}

func NovaMascara() *Mascara {
	return &Mascara{ipPara: map[string]string{}, apelido: map[string]string{}}
}

func ipMascaravel(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() == nil {
		return false
	}
	return !ip.IsLoopback() && !ip.IsUnspecified()
}

func (m *Mascara) Mascarar(s string) string {
	if m == nil {
		return s
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return reIPv4.ReplaceAllStringFunc(s, func(ip string) string {
		if !ipMascaravel(ip) {
			return ip
		}
		if a, ok := m.ipPara[ip]; ok {
			return a
		}
		a := "<ip>"
		if n := len(m.ipPara); n > 0 {
			a = fmt.Sprintf("<ip%d>", n+1)
		}
		m.ipPara[ip], m.apelido[a] = a, ip
		return a
	})
}

func (m *Mascara) Desmascarar(s string) string {
	if m == nil {
		return s
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return reApelidoIP.ReplaceAllStringFunc(s, func(a string) string {
		if ip, ok := m.apelido[a]; ok {
			return ip
		}
		return a
	})
}

func (m *Mascara) Tabela() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for a, ip := range m.apelido {
		out = append(out, a+"="+ip)
	}
	sort.Strings(out)
	return out
}

func (c *Config) mascararIP() bool {
	return c.Privacidade.MascararIP == nil || *c.Privacidade.MascararIP
}

type Privacidade struct {
	MascararIP *bool `json:"mascarar_ip,omitempty"`
}
