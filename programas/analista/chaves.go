package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	motivoCota       = "cota"
	motivoCredencial = "credencial"
)

const (
	esperaCotaPadrao       = 10 * time.Minute
	esperaCredencialPadrao = 30 * time.Minute
)

type ChavesCfg struct {
	EsperaCota string `json:"espera_cota,omitempty"`

	EsperaCredencial string `json:"espera_credencial,omitempty"`

	Estado string `json:"estado,omitempty"`
}

func (c ChavesCfg) esperaDe(motivo string) time.Duration {
	s, padrao := c.EsperaCota, esperaCotaPadrao
	if motivo == motivoCredencial {
		s, padrao = c.EsperaCredencial, esperaCredencialPadrao
	}
	if s == "" {
		return padrao
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return padrao
	}
	return d
}

type recusa struct {
	Motivo  string    `json:"motivo"`
	Quando  time.Time `json:"quando"`
	Ate     time.Time `json:"ate"`
	Detalhe string    `json:"detalhe,omitempty"`
}

type estadoChaves struct {
	Recusas map[string]recusa `json:"recusas"`
}

func (c *Config) arquivoDeEstadoChaves() string {
	if v := strings.TrimSpace(c.Chaves.Estado); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("ANALISTA_CHAVES")); v != "" {
		return v
	}
	if c.Arquivo != "" {
		return filepath.Join(filepath.Dir(c.Arquivo), ".analista-chaves.json")
	}
	return ""
}

func lerEstadoChaves(arq string) estadoChaves {
	e := estadoChaves{Recusas: map[string]recusa{}}
	if arq == "" {
		return e
	}
	b, err := os.ReadFile(arq)
	if err != nil {
		return e
	}
	if json.Unmarshal(b, &e) != nil || e.Recusas == nil {
		return estadoChaves{Recusas: map[string]recusa{}}
	}
	return e
}

func gravarEstadoChaves(arq string, e estadoChaves) {
	if arq == "" {
		return
	}
	b, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(arq, append(b, '\n'), 0o600)
}

type Pool struct {
	cfg    ChavesCfg
	arq    string
	vars   []string
	chaves []string
}

func NovoPool(cfg *Config, b Backend) *Pool {
	if len(b.ChavesEnv) == 0 {
		return nil
	}
	p := &Pool{cfg: cfg.Chaves, arq: cfg.arquivoDeEstadoChaves()}
	for _, v := range b.ChavesEnv {
		valor := strings.TrimSpace(expandirEnv(v))
		if valor == "" {
			continue
		}
		p.vars = append(p.vars, v)
		p.chaves = append(p.chaves, valor)
	}
	if len(p.chaves) == 0 {
		return nil
	}
	return p
}

func (p *Pool) Ordem() []int {
	e := lerEstadoChaves(p.arq)
	agora := time.Now()
	var livres, esperando []int
	for i, v := range p.vars {
		r, tem := e.Recusas[v]
		if !tem || agora.After(r.Ate) {
			livres = append(livres, i)
			continue
		}
		esperando = append(esperando, i)
	}
	for a := 0; a < len(esperando); a++ {
		for b := a + 1; b < len(esperando); b++ {
			if e.Recusas[p.vars[esperando[b]]].Ate.Before(e.Recusas[p.vars[esperando[a]]].Ate) {
				esperando[a], esperando[b] = esperando[b], esperando[a]
			}
		}
	}
	return append(livres, esperando...)
}

func (p *Pool) Chave(i int) string { return p.chaves[i] }

func (p *Pool) Nome(i int) string {
	v := p.vars[i]
	if s := strings.TrimPrefix(v, "{{env:"); s != v {
		return strings.TrimSuffix(s, "}}")
	}
	return fmt.Sprintf("chave %d", i+1)
}

func (p *Pool) Len() int { return len(p.chaves) }

func (p *Pool) Recusar(i int, motivo, detalhe string) {
	e := lerEstadoChaves(p.arq)
	agora := time.Now()
	e.Recusas[p.vars[i]] = recusa{
		Motivo: motivo, Quando: agora, Ate: agora.Add(p.cfg.esperaDe(motivo)),
		Detalhe: primeirasLinhas(detalhe, 1),
	}
	gravarEstadoChaves(p.arq, e)
}

func (p *Pool) Liberar(i int) {
	e := lerEstadoChaves(p.arq)
	if _, tem := e.Recusas[p.vars[i]]; !tem {
		return
	}
	delete(e.Recusas, p.vars[i])
	gravarEstadoChaves(p.arq, e)
}

func motivoDaRecusa(status int, corpo string) string {
	switch status {
	case 401, 403:
		return motivoCredencial
	case 402, 429:
		return motivoCota
	}
	baixo := strings.ToLower(corpo)
	for _, marca := range []string{
		"insufficient_quota", "insufficient quota", "quota exceeded",
		"exceeded your current quota", "billing_hard_limit_reached",
		"credit balance is too low", "rate_limit_exceeded",
	} {
		if strings.Contains(baixo, marca) {
			return motivoCota
		}
	}
	for _, marca := range []string{
		"invalid_api_key", "invalid api key", "incorrect api key",
		"authentication_error", "unauthorized",
	} {
		if strings.Contains(baixo, marca) {
			return motivoCredencial
		}
	}
	return ""
}

type erroDeChave struct {
	motivo string
	err    error
}

func (e *erroDeChave) Error() string {
	return fmt.Sprintf("a chave foi recusada (%s): %v", e.motivo, e.err)
}

func (e *erroDeChave) Unwrap() error { return e.err }
