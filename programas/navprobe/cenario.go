package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type Cenario struct {
	ID       string   `json:"id"`
	Titulo   string   `json:"titulo"`
	Porque   string   `json:"porque"`
	Quando   Quando   `json:"quando"`
	Passos   []Passo  `json:"passos"`
	Confirma Confirma `json:"confirma"`

	Arquivo string `json:"-"`
}

type Quando struct {
	Intrusivo bool `json:"intrusivo"`

	MudaEstadoLocal bool `json:"muda_estado_local"`

	RequerFato []string `json:"requer_fato"`
}

type Passo struct {
	Acao string `json:"acao"`
	Nome string `json:"nome"`

	URL     string `json:"url"`
	JS      string `json:"js"`
	Seletor string `json:"seletor"`
	Valor   string `json:"valor"`
	MS      int    `json:"ms"`
	Formato string `json:"formato"`
	Descr   string `json:"descr"`

	PararSe string `json:"parar_se"`
}

type Confirma struct {
	Se      string   `json:"se"`
	FType   string   `json:"ftype"`
	Sev     string   `json:"sev"`
	Titulo  string   `json:"titulo"`
	Detalhe string   `json:"detalhe"`
	Cmds    []string `json:"cmds"`
}

var acoesValidas = map[string]bool{
	"abrir": true, "navegar": true, "esperar_rede": true, "esperar": true,
	"avaliar": true, "preencher": true, "clicar": true, "snapshot": true,
	"conteudo": true, "rede": true, "console": true, "fechar": true,
	"destravar": true, "limpar_sessao": true,
}

var sevValidas = map[string]bool{"info": true, "low": true, "medium": true, "high": true, "crit": true}

func (c *Cenario) Valida() error {
	if strings.TrimSpace(c.ID) == "" {
		return fmt.Errorf("cenário sem id")
	}
	if strings.TrimSpace(c.Titulo) == "" {
		return fmt.Errorf("%s: sem titulo", c.ID)
	}
	if len(c.Passos) == 0 {
		return fmt.Errorf("%s: sem passos", c.ID)
	}
	if c.Confirma.Se == "" {
		return fmt.Errorf("%s: `confirma.se` vazio — cenário que não pode confirmar nada é cenário morto", c.ID)
	}
	if c.Confirma.FType == "" {
		return fmt.Errorf("%s: `confirma.ftype` vazio — o motor indexa achado por ftype", c.ID)
	}
	if !sevValidas[c.Confirma.Sev] {
		return fmt.Errorf("%s: severidade %q inválida (info|low|medium|high|crit)", c.ID, c.Confirma.Sev)
	}

	nomes := map[string]bool{}
	for i, p := range c.Passos {
		if !acoesValidas[p.Acao] {
			return fmt.Errorf("%s: passo %d tem ação desconhecida %q", c.ID, i+1, p.Acao)
		}
		switch p.Acao {
		case "abrir", "navegar":
			if p.URL == "" {
				return fmt.Errorf("%s: passo %d (%s) sem url", c.ID, i+1, p.Acao)
			}
		case "avaliar":
			if p.JS == "" {
				return fmt.Errorf("%s: passo %d (avaliar) sem js", c.ID, i+1)
			}
		case "clicar":
			if p.Seletor == "" {
				return fmt.Errorf("%s: passo %d (clicar) sem seletor", c.ID, i+1)
			}
		case "preencher":
			if p.Seletor == "" {
				return fmt.Errorf("%s: passo %d (preencher) sem seletor", c.ID, i+1)
			}
		}
		if p.PararSe != "" && !nomes[p.PararSe] {
			return fmt.Errorf("%s: passo %d faz parar_se em %q, que nenhum passo anterior produziu", c.ID, i+1, p.PararSe)
		}
		if p.Nome != "" {
			nomes[p.Nome] = true
		}
	}
	if !nomes[c.Confirma.Se] {
		return fmt.Errorf("%s: `confirma.se` aponta para %q, que nenhum passo produz", c.ID, c.Confirma.Se)
	}
	for _, ref := range refsDoTexto(c.Confirma.Detalhe) {
		if !nomes[ref] {
			return fmt.Errorf("%s: detalhe cita {%s}, que nenhum passo produz", c.ID, ref)
		}
	}
	return nil
}

func refsDoTexto(s string) []string {
	var out []string
	for i := 0; i < len(s); i++ {
		if s[i] != '{' {
			continue
		}
		j := strings.IndexByte(s[i:], '}')
		if j < 0 {
			break
		}
		nome := s[i+1 : i+j]
		if nome != "" && nome != "alvo" && !strings.ContainsAny(nome, " \t{") {
			out = append(out, nome)
		}
		i += j
	}
	return out
}

func CarregarCenarios(dir string) ([]*Cenario, error) {
	entradas, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("cenários em %s: %w", dir, err)
	}
	var out []*Cenario
	for _, e := range entradas {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			continue
		}
		caminho := filepath.Join(dir, e.Name())
		b, err := os.ReadFile(caminho)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", caminho, err)
		}
		var c Cenario
		dec := json.NewDecoder(strings.NewReader(string(b)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			return nil, fmt.Errorf("%s: %w", caminho, err)
		}
		c.Arquivo = caminho
		if err := c.Valida(); err != nil {
			return nil, fmt.Errorf("%s: %w", caminho, err)
		}
		out = append(out, &c)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("nenhum cenário .json em %s", dir)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
