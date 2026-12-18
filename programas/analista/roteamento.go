package main

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

const blocoClassificador = `

ROTEAMENTO: você é o modelo rápido desta tarefa. No objeto JSON raiz da sua
resposta, inclua também "confianca" (número de 0 a 1: quão seguro você está) e
"escalar" (true se o caso pede um modelo mais forte: ambiguidade real, impacto
alto, raciocínio longo, ou você não tem certeza). Na dúvida, escale.`

var ordemSev = map[string]int{"info": 0, "low": 1, "med": 2, "high": 3, "crit": 4}

func (c *Config) roteado() bool {
	return len(c.Modelos) > 0 && c.Roteamento != nil
}

func (c *Config) planoDaRota(rota, sev string) (ordem []string, classificar bool, motivo string) {
	r := c.Roteamento
	primeiro := ""
	switch {
	case r.Fixo[rota] != "":
		primeiro, motivo = r.Fixo[rota], "rota fixa"
	case r.Classificador != "" && r.Pesado != "" && sevAtinge(sev, r.EscalarSe.SevMinima):
		primeiro, motivo = r.Pesado, fmt.Sprintf("severidade %s ≥ %s", sev, r.EscalarSe.SevMinima)
	case r.Classificador != "":
		primeiro = r.Classificador
		classificar = r.Pesado != "" && r.Pesado != r.Classificador
	default:
		primeiro = r.Pesado
	}
	vistos := map[string]bool{}
	for _, n := range append([]string{primeiro}, r.Queda...) {
		if n != "" && !vistos[n] {
			vistos[n] = true
			ordem = append(ordem, n)
		}
	}
	return ordem, classificar, motivo
}

func sevAtinge(sev, minima string) bool {
	if sev == "" || minima == "" {
		return false
	}
	s, ok1 := ordemSev[sev]
	m, ok2 := ordemSev[minima]
	return ok1 && ok2 && s >= m
}

func precisaEscalar(texto string, es EscalarSe) (bool, string) {
	var v struct {
		Confianca *float64 `json:"confianca"`
		Escalar   *bool    `json:"escalar"`
	}
	if err := decodificar(texto, &v); err != nil {
		return true, "a resposta do classificador não é JSON válido"
	}
	if v.Escalar != nil && *v.Escalar {
		return true, "o classificador pediu"
	}
	if es.ConfiancaAbaixo > 0 {
		if v.Confianca == nil {
			return true, "o classificador não informou a confiança"
		}
		if *v.Confianca < es.ConfiancaAbaixo {
			return true, fmt.Sprintf("confiança %.2f abaixo de %.2f", *v.Confianca, es.ConfiancaAbaixo)
		}
	}
	return false, ""
}

func (c *Cliente) PerguntarRota(ctx context.Context, rota, tarefa, sistema, prompt, sev string) (*Resposta, error) {
	sistema, prompt = c.masc.Mascarar(sistema), c.masc.Mascarar(prompt)
	r, err := c.perguntarRotaCru(ctx, rota, tarefa, sistema, prompt, sev)
	if err != nil {
		return nil, err
	}
	r.Texto = c.masc.Desmascarar(r.Texto)
	return r, nil
}

func (c *Cliente) perguntarRotaCru(ctx context.Context, rota, tarefa, sistema, prompt, sev string) (*Resposta, error) {
	if !c.cfg.roteado() {
		return c.perguntarAtivo(ctx, tarefa, sistema, prompt)
	}
	ordem, classificar, motivo := c.cfg.planoDaRota(rota, sev)
	if len(ordem) == 0 {
		return nil, fmt.Errorf("roteamento: nenhum modelo para a rota %q", rota)
	}
	var falhas []string
	for i, nome := range ordem {
		ehClassificador := classificar && i == 0
		sis := sistema
		if ehClassificador {
			sis += blocoClassificador
		}
		r, err := c.perguntarModelo(ctx, nome, tarefa, sis, prompt)
		if err != nil {
			falhas = append(falhas, nome+": "+err.Error())
			if ctx.Err() != nil {
				break
			}
			continue
		}
		r.Rota, r.Queda = rota, falhas
		if i == 0 && motivo != "" && !ehClassificador {
			r.MotivoRota = motivo
		}
		if !ehClassificador {
			return r, nil
		}
		esc, porque := precisaEscalar(r.Texto, c.cfg.Roteamento.EscalarSe)
		if !esc {
			return r, nil
		}
		pesado := c.cfg.Roteamento.Pesado
		r2, err2 := c.perguntarModelo(ctx, pesado, tarefa, sistema, prompt)
		if err2 != nil {
			r.Queda = append(falhas, pesado+": "+err2.Error())
			r.MotivoRota = "quis escalar (" + porque + "), mas o pesado falhou"
			return r, nil
		}
		r2.Rota, r2.Queda, r2.Escalado = rota, falhas, true
		r2.MotivoRota = porque
		r2.DurMS += r.DurMS
		return r2, nil
	}
	return nil, fmt.Errorf("roteamento %q: todos os modelos falharam — %s", rota, strings.Join(falhas, "; "))
}

func (c *Cliente) perguntarModelo(ctx context.Context, nome, tarefa, sistema, prompt string) (*Resposta, error) {
	m, ok := c.cfg.Modelos[nome]
	if !ok {
		return nil, fmt.Errorf("modelo %q não cadastrado", nome)
	}
	b, ok := c.cfg.Backends[m.Backend]
	if !ok {
		return nil, fmt.Errorf("modelo %q: backend %q não existe", nome, m.Backend)
	}
	r, err := c.comTentativas(ctx, func() (*Resposta, error) {
		return c.uma(ctx, m.Backend, b, &m, tarefa, sistema, prompt)
	})
	if err != nil {
		return nil, err
	}
	r.ModeloNome = nome
	return r, nil
}

func sevMaxima(payload string) string {
	var doc any
	if json.Unmarshal([]byte(payload), &doc) != nil {
		return ""
	}
	melhor := ""
	var andar func(v any)
	andar = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			for k, x := range t {
				if s, ok := x.(string); ok && k == "sev" {
					if o, ok := ordemSev[s]; ok && (melhor == "" || o > ordemSev[melhor]) {
						melhor = s
					}
				}
				andar(x)
			}
		case []any:
			for _, x := range t {
				andar(x)
			}
		}
	}
	andar(doc)
	return melhor
}

func (c *Config) nomesDeModelos() []string {
	out := make([]string, 0, len(c.Modelos))
	for n := range c.Modelos {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
