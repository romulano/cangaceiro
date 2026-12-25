package main

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

var escopoPadrao = []string{"172.16.0.0/12"}

type Escopo struct {
	redes     []*net.IPNet
	localhost bool
}

func NovoEscopo(extra []string, permitirLocalhost bool) (*Escopo, error) {
	e := &Escopo{localhost: permitirLocalhost}
	for _, c := range append(append([]string{}, escopoPadrao...), extra...) {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if !strings.Contains(c, "/") {
			if ip := net.ParseIP(c); ip != nil {
				bits := 32
				if ip.To4() == nil {
					bits = 128
				}
				e.redes = append(e.redes, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
				continue
			}
		}
		_, rede, err := net.ParseCIDR(c)
		if err != nil {
			return nil, fmt.Errorf("escopo inválido %q: %w", c, err)
		}
		e.redes = append(e.redes, rede)
	}
	return e, nil
}

func (e *Escopo) Checa(bruta string) (string, error) {
	u, err := url.Parse(bruta)
	if err != nil {
		return "", fmt.Errorf("URL inválida %q: %w", bruta, err)
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("URL sem host: %q", bruta)
	}

	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		resolvidos, err := net.LookupIP(host)
		if err != nil || len(resolvidos) == 0 {
			return "", fmt.Errorf("o nome %q não resolve nesta máquina — registre o nome→IP com a ferramenta etc_hosts do Cangaceiro e rode de novo (host: %s)", host, host)
		}
		ips = resolvidos
	}

	for _, ip := range ips {
		if ip.IsLoopback() {
			if e.localhost {
				return ip.String(), nil
			}
			return "", fmt.Errorf("%s aponta para %s (loopback); use -allow-localhost se for de propósito", host, ip)
		}
		for _, rede := range e.redes {
			if rede.Contains(ip) {
				return ip.String(), nil
			}
		}
	}
	return "", fmt.Errorf("%s aponta para %s, fora do escopo autorizado (%s) — amplie com -escopo <cidr>",
		host, ips[0], strings.Join(e.textos(), ", "))
}

func (e *Escopo) textos() []string {
	out := make([]string, 0, len(e.redes))
	for _, r := range e.redes {
		out = append(out, r.String())
	}
	return out
}
