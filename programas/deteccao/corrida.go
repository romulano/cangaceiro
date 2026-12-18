package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type Etapa struct {
	N         int    `json:"n"`
	Onda      int    `json:"onda"`
	Regra     string `json:"regra"`
	Fase      string `json:"fase"`
	Comando   string `json:"comando"`
	Status    string `json:"status"`
	Detalhe   string `json:"detalhe"`
	DuracaoMS int64  `json:"duracao_ms"`
	Eventos   int    `json:"eventos"`
}

type Corrida struct {
	Modo   string  `json:"modo"`
	Inicio string  `json:"inicio"`
	Fim    string  `json:"fim"`
	Saida  string  `json:"saida"`
	Etapas []Etapa `json:"etapas"`

	Arquivo string `json:"-"`

	semComando int `json:"-"`
}

func (c *Corrida) SemComando() int { return c.semComando }

func (c *Corrida) FuzzTerminou() bool {
	achou := false
	for _, e := range c.Etapas {
		ferr, args := ferramentaEArgs(e.Comando)
		if len(wordlistsDe(args)) == 0 && ferr != "dirfuzz" && ferr != "vhostfuzz" {
			continue
		}
		achou = true
		if e.Status != "ok" && e.Status != "vazio" {
			return false
		}
	}
	return achou
}

type Uso struct {
	Ferramenta string
	Execucoes  int
	Alvos      []string
	Wordlists  []string
	DuracaoMS  int64
	Eventos    int
	Regras     []string
}

func LerCorrida(caminho string) (*Corrida, error) {
	b, err := os.ReadFile(caminho)
	if err != nil {
		return nil, err
	}
	var c Corrida
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s não é o motor-resultado.json do ctfmotor: %w", caminho, err)
	}
	if len(c.Etapas) == 0 {
		return nil, fmt.Errorf("%s não tem nenhuma etapa — nada foi executado, e não há rastro a descrever", caminho)
	}
	c.Arquivo = caminho
	return &c, nil
}

func (c *Corrida) Usos() []Uso {
	por := map[string]*Uso{}
	for _, e := range c.Etapas {
		ferr, args := ferramentaEArgs(e.Comando)
		if ferr == "" {
			c.semComando++
			continue
		}
		u, ok := por[ferr]
		if !ok {
			u = &Uso{Ferramenta: ferr}
			por[ferr] = u
		}
		u.Execucoes++
		u.DuracaoMS += e.DuracaoMS
		u.Eventos += e.Eventos
		u.Regras = juntarUnico(u.Regras, e.Regra)
		for _, w := range wordlistsDe(args) {
			u.Wordlists = juntarUnico(u.Wordlists, w)
		}
		if alvo := alvoDe(args); alvo != "" {
			u.Alvos = juntarUnico(u.Alvos, alvo)
		}
	}
	nomes := make([]string, 0, len(por))
	for n := range por {
		nomes = append(nomes, n)
	}
	sort.Strings(nomes)
	out := make([]Uso, 0, len(nomes))
	for _, n := range nomes {
		u := por[n]
		sort.Strings(u.Alvos)
		sort.Strings(u.Wordlists)
		sort.Strings(u.Regras)
		out = append(out, *u)
	}
	return out
}

const marcaEmbutido = "(embutido)"

func ferramentaEArgs(cmd string) (string, []string) {
	campos := strings.Fields(cmd)
	if len(campos) == 0 {
		return "", nil
	}
	if campos[0] == marcaEmbutido {
		return "ctfmotor", campos[1:]
	}
	return filepath.Base(campos[0]), campos[1:]
}

func wordlistsDe(args []string) []string {
	var out []string
	for i, a := range args {
		switch a {
		case "-w", "-wordlist", "-passlist", "-userlist", "-lista":
			if i+1 < len(args) {
				out = append(out, args[i+1])
			}
		}
	}
	return out
}

func alvoDe(args []string) string {
	for i, a := range args {
		switch a {
		case "-u", "-t", "-h", "-U", "-target", "-alvo":
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				return args[i+1]
			}
		}
	}
	for _, a := range args {
		if strings.HasPrefix(a, "http://") || strings.HasPrefix(a, "https://") {
			return a
		}
	}
	return ""
}

func juntarUnico(lista []string, v string) []string {
	if strings.TrimSpace(v) == "" {
		return lista
	}
	for _, x := range lista {
		if x == v {
			return lista
		}
	}
	return append(lista, v)
}

func LinhasDaWordlist(caminho string) int {
	b, err := os.ReadFile(caminho)
	if err != nil {
		return -1
	}
	n := 0
	for _, l := range strings.Split(string(b), "\n") {
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
			n++
		}
	}
	return n
}
