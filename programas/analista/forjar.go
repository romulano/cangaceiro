package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

type Lacuna struct {
	Host      string   `json:"host"`
	Porta     int      `json:"porta"`
	Servico   string   `json:"servico"`
	Banner    string   `json:"banner"`
	Classe    string   `json:"classe"`
	TetoMin   int      `json:"teto_min"`
	JaExistem []string `json:"ja_existem"`

	ImagensAceitas []string `json:"imagens_aceitas,omitempty"`

	Pedida string `json:"ferramenta_pedida"`

	CVE string `json:"cve,omitempty"`

	Reparo *ReparoForja `json:"reparo,omitempty"`
}

type ReparoForja struct {
	Nome      string `json:"nome"`
	Codigo    string `json:"codigo_anterior"`
	Erro      string `json:"erro"`
	Etapa     string `json:"etapa"`
	Tentativa int    `json:"tentativa"`
}

type Ferramenta struct {
	Nome       string   `json:"nome"`
	Servico    string   `json:"servico"`
	Porque     string   `json:"porque"`
	Espera     string   `json:"espera"`
	Eventos    []string `json:"eventos"`
	Argv       []string `json:"argv"`
	EsforcoMin int      `json:"esforco_min"`
	Ganho      string   `json:"ganho"`
	Sev        string   `json:"sev"`
	Codigo     string   `json:"codigo"`
	GoMod      string   `json:"go_mod"`
	TesteImg   string   `json:"teste_imagem"`
	TestePort  int      `json:"teste_porta"`
	TesteEnv   []string `json:"teste_env"`

	TestePreparo string `json:"teste_preparo,omitempty"`

	TesteImgCorrigida string `json:"teste_imagem_corrigida,omitempty"`
}

func (a *Analista) Forjar(ctx context.Context, entrada string) (*Ferramenta, error) {
	a.tarefaCfg = a.cfg.Tarefas["forjar"]
	if a.tarefaCfg.Desligada {
		return nil, fmt.Errorf("tarefa `forjar` desligada no config")
	}
	var l Lacuna
	if err := json.Unmarshal([]byte(entrada), &l); err != nil {
		return nil, fmt.Errorf("lacuna ilegível: %w", err)
	}
	if l.Porta <= 0 {
		return nil, fmt.Errorf("lacuna sem porta")
	}

	res, err := a.cli.Perguntar(ctx, "forjar", a.personalidade(), a.promptForjar(l))
	if err != nil {
		return nil, err
	}
	var f Ferramenta
	if err := decodificar(res.Texto, &f); err != nil {
		return nil, err
	}
	if err := conferirFerramenta(&f, l); err != nil {
		return nil, err
	}
	a.saida.Forja(&f, res)
	return &f, nil
}

func conferirFerramenta(f *Ferramenta, l Lacuna) error {
	f.Nome = strings.TrimSpace(strings.ToLower(f.Nome))
	if f.Nome == "" {
		return fmt.Errorf("resposta sem nome de ferramenta")
	}
	for _, existente := range l.JaExistem {
		if existente == f.Nome {
			return fmt.Errorf("nome %q já existe em programas/: a forja cria, nunca reescreve", f.Nome)
		}
	}
	if strings.TrimSpace(f.Codigo) == "" {
		return fmt.Errorf("resposta sem código")
	}
	if len(f.Argv) == 0 {
		return fmt.Errorf("resposta sem argv: o motor não saberia chamar a ferramenta")
	}
	if f.TesteImg == "" || f.TestePort <= 0 {
		return fmt.Errorf("resposta sem alvo falso (teste_imagem/teste_porta): " +
			"ferramenta nova não estreia contra o alvo real")
	}
	if f.EsforcoMin > l.TetoMin {
		return fmt.Errorf("esforço declarado (%d min) acima do teto da forja (%d min)",
			f.EsforcoMin, l.TetoMin)
	}
	return nil
}
