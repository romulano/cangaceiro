package main

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

const (
	GatePlano     = "g0-plano"
	GateDespacho  = "g1-despacho"
	GateVoo       = "g1.5-voo"
	GateLote      = "g2-lote"
	GateFato      = "g3-fato"
	GateApreender = "g4-aprender"
)

var vocabulario = map[string]map[string]bool{
	GatePlano:     {"aprovar_plano": true, "cortar": true, "reordenar": true},
	GateDespacho:  {"vetar": true, "reescrever": true, "repriorizar": true, "seguir": true},
	GateVoo:       {"abortar": true, "seguir": true},
	GateLote:      {"descartar_cluster": true, "manter_cluster": true, "refazer": true, "seguir": true},
	GateFato:      {"promover": true, "descartar": true, "rebaixar": true, "elevar": true, "medir": true, "seguir": true},
	GateApreender: {"corrigir_peso": true, "suspender_regra": true, "seguir": true},
}

func GateConhecido(g string) bool { _, ok := vocabulario[g]; return ok }

type Decisao struct {
	Verbo  string `json:"verbo"`
	Porque string `json:"porque"`

	Cluster    *int     `json:"cluster,omitempty"`
	Chave      string   `json:"chave,omitempty"`
	Alvo       string   `json:"alvo,omitempty"`
	Regra      string   `json:"regra,omitempty"`
	Ferramenta string   `json:"ferramenta,omitempty"`
	Argv       []string `json:"argv,omitempty"`
	Sev        string   `json:"sev,omitempty"`
	Peso       float64  `json:"peso,omitempty"`
	Reverter   bool     `json:"reverter,omitempty"`

	Modelo     string `json:"modelo,omitempty"`
	Escalado   bool   `json:"escalado,omitempty"`
	MotivoRota string `json:"motivo_rota,omitempty"`
}

type Auditoria struct {
	Decisoes []Decisao `json:"decisoes"`
	Nota     string    `json:"nota,omitempty"`
}

type Lembrete struct {
	Gate   string `json:"gate"`
	Chave  string `json:"chave"`
	Verbo  string `json:"verbo"`
	Porque string `json:"porque"`
}

const maxLembretes = 40

const maxPorqueLembrado = 160

func (a *Analista) Auditar(ctx context.Context, gate, payload string) (*Auditoria, error) {
	permitidos, ok := vocabulario[gate]
	if !ok {
		return nil, fmt.Errorf("gate desconhecido: %q", gate)
	}
	a.tarefaCfg = a.cfg.Tarefas["auditar"]
	if a.tarefaCfg.Desligada {
		return nil, fmt.Errorf("tarefa `auditar` desligada no config")
	}
	res, err := a.cli.PerguntarRota(ctx, gate, "auditar", a.personalidade(), a.promptAuditar(gate, payload), sevMaxima(payload))
	if err != nil {
		return nil, err
	}
	var au Auditoria
	if err := decodificar(res.Texto, &au); err != nil {
		return nil, err
	}

	vivas := make([]Decisao, 0, len(au.Decisoes))
	for _, d := range au.Decisoes {
		d.Verbo = strings.TrimSpace(strings.ToLower(d.Verbo))
		if !permitidos[d.Verbo] {
			a.saida.Log(fmt.Sprintf("auditoria %s: verbo %q não pertence a este gate — descartado",
				gate, d.Verbo), "aviso")
			continue
		}
		if d.Verbo == "seguir" {
			continue
		}
		if strings.TrimSpace(d.Porque) == "" {
			a.saida.Log(fmt.Sprintf("auditoria %s: verbo %q sem motivo — descartado", gate, d.Verbo), "aviso")
			continue
		}
		if !sevValidas[d.Sev] {
			d.Sev = ""
		}
		if d.Verbo == "medir" {
			args, motivo := a.trilhos.Conferir(d.Ferramenta, d.Argv)
			if motivo != "" {
				a.saida.Recusa(d.Ferramenta, d.Argv, "medir: "+motivo)
				continue
			}
			d.Argv = args
		}
		d.Modelo = firstNonVazio(res.ModeloNome, res.Modelo)
		d.Escalado, d.MotivoRota = res.Escalado, res.MotivoRota
		vivas = append(vivas, d)
	}
	au.Decisoes = vivas
	a.lembrar(gate, vivas)
	a.saida.Auditoria(gate, &au, res)
	return &au, nil
}

func (a *Analista) lembrar(gate string, ds []Decisao) {
	for _, d := range ds {
		chave := d.Chave
		if chave == "" {
			chave = firstNonVazio(d.Alvo, d.Ferramenta, d.Regra)
		}
		if d.Cluster != nil {
			chave = fmt.Sprintf("%s cluster[%d]", chave, *d.Cluster)
		}
		porque := d.Porque
		if len(porque) > maxPorqueLembrado {
			porque = porque[:maxPorqueLembrado] + "…"
		}
		a.memoria = append(a.memoria, Lembrete{Gate: gate, Chave: chave, Verbo: d.Verbo, Porque: porque})
	}
	if n := len(a.memoria) - maxLembretes; n > 0 {
		a.memoria = a.memoria[n:]
	}
}

func (a *Analista) blocoMemoria() string {
	if len(a.memoria) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\nO QUE VOCÊ JÁ DECIDIU NESTA CORRIDA (não se contradiga, e não rejulgue o que já julgou)\n\n")
	for _, l := range a.memoria {
		fmt.Fprintf(&b, "  [%s] %s → %s: %s\n", l.Gate, l.Chave, l.Verbo, l.Porque)
	}
	return b.String()
}

func firstNonVazio(vs ...string) string {
	for _, v := range vs {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func verbosDoGate(gate string) []string {
	var out []string
	for v := range vocabulario[gate] {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}
