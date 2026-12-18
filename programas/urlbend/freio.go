package main

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

var sufixosInternos = []string{
	".internal", ".local", ".localdomain", ".svc.cluster.local", ".lab", ".test", ".invalid",
}

var nomesInternos = map[string]bool{
	"localhost":                true,
	"metadata.google.internal": true,
	"metadata":                 true,
	"instance-data":            true,
	"kubernetes.default.svc":   true,
	"host.docker.internal":     true,
	"169.254.169.254.nip.io":   true,
	"127-0-0-1.nip.io":         true,
	"localtest.me":             true,
	"127.0.0.1.nip.io":         true,
}

func ipInterno(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsPrivate() || ip.IsUnspecified() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return true
		}
	}
	return false
}

var reRotuloIP = regexp.MustCompile(`^(\d{1,3})[-.](\d{1,3})[-.](\d{1,3})[-.](\d{1,3})\.`)

func nomeResolvedorInterno(host string) bool {
	m := reRotuloIP.FindStringSubmatch(strings.ToLower(host) + ".")
	if m == nil {
		return false
	}
	b := make([]byte, 4)
	for i := 0; i < 4; i++ {
		n, err := strconv.Atoi(m[i+1])
		if err != nil || n > 255 {
			return false
		}
		b[i] = byte(n)
	}
	return ipInterno(net.IPv4(b[0], b[1], b[2], b[3]))
}

func hostPermitido(host string, meus []string) (bool, string) {
	h := strings.ToLower(strings.Trim(host, "[]"))
	if h == "" {
		return false, "URL sem host"
	}
	for _, m := range meus {
		if m != "" && strings.EqualFold(strings.Trim(m, "[]"), h) {
			return true, ""
		}
	}
	if ip := net.ParseIP(h); ip != nil {
		if ipInterno(ip) {
			return true, ""
		}
		return false, fmt.Sprintf("%s é um IP PÚBLICO de terceiro — o -alvo só aceita destino interno "+
			"(loopback, RFC1918, 100.64/10, 169.254/16) ou um endereço seu, declarado em -oob/-redir-base", h)
	}
	if ip := ipLegado(h); ip != nil {
		if ipInterno(ip) {
			return true, ""
		}
		return false, fmt.Sprintf("%s é o IP PÚBLICO %s escrito em forma legada (inet_aton) — "+
			"o -alvo só aceita destino interno ou um endereço seu, declarado em -oob/-redir-base",
			h, ip)
	}
	if nomesInternos[h] {
		return true, ""
	}
	for _, s := range sufixosInternos {
		if strings.HasSuffix(h, s) {
			return true, ""
		}
	}
	if nomeResolvedorInterno(h) {
		return true, ""
	}
	return false, fmt.Sprintf("%s é um nome público — o -alvo só aceita destino interno "+
		"(*.internal, *.local, *.svc.cluster.local, metadata.google.internal, IP interno) "+
		"ou um endereço seu, declarado em -oob/-redir-base", h)
}

var reSegredoMetadata = regexp.MustCompile(
	`(?i)(security-credentials|/token\b|/credentials\b|/computeMetadata/v1/instance/service-accounts)`)

func caminhoDeSegredo(path string) bool { return reSegredoMetadata.MatchString(path) }

func ipLegado(host string) net.IP {
	h := strings.TrimSuffix(host, ".")
	if h == "" {
		return nil
	}
	partes := strings.Split(h, ".")
	if len(partes) > 4 {
		return nil
	}
	vals := make([]uint64, 0, 4)
	for _, p := range partes {
		v, ok := numeroLegado(p)
		if !ok {
			return nil
		}
		vals = append(vals, v)
	}
	var u uint64
	switch len(vals) {
	case 1:
		u = vals[0]
	case 2:
		if vals[0] > 0xff || vals[1] > 0xffffff {
			return nil
		}
		u = vals[0]<<24 | vals[1]
	case 3:
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
			return nil
		}
		u = vals[0]<<24 | vals[1]<<16 | vals[2]
	case 4:
		for _, v := range vals {
			if v > 0xff {
				return nil
			}
		}
		u = vals[0]<<24 | vals[1]<<16 | vals[2]<<8 | vals[3]
	default:
		return nil
	}
	if u > 0xffffffff {
		return nil
	}
	return net.IPv4(byte(u>>24), byte(u>>16), byte(u>>8), byte(u))
}

func numeroLegado(s string) (uint64, bool) {
	if s == "" {
		return 0, false
	}
	base := 10
	switch {
	case strings.HasPrefix(s, "0x"), strings.HasPrefix(s, "0X"):
		base, s = 16, s[2:]
		if s == "" {
			return 0, false
		}
	case len(s) > 1 && s[0] == '0':
		base, s = 8, s[1:]
	}
	v, err := strconv.ParseUint(s, base, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}
