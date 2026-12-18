package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Chamada struct {
	TS     string `json:"ts"`
	Tarefa string `json:"tarefa"`

	Entrada  string `json:"entrada,omitempty"`
	Contexto string `json:"contexto,omitempty"`

	RespostaCrua string `json:"resposta_crua"`

	Decidido json.RawMessage `json:"decidido"`

	Backend string `json:"backend,omitempty"`
	Modelo  string `json:"modelo,omitempty"`
	DurMS   int64  `json:"dur_ms,omitempty"`
}

type Gravador struct {
	arq string
}

func NovoGravador(dir string) (*Gravador, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("gravação em %s: %w", dir, err)
	}
	return &Gravador{arq: filepath.Join(dir, "chamadas.ndjson")}, nil
}

func (g *Gravador) Gravar(c Chamada) {
	if g == nil {
		return
	}
	if c.TS == "" {
		c.TS = time.Now().Format(time.RFC3339)
	}
	b, err := json.Marshal(c)
	if err != nil {
		return
	}
	f, err := os.OpenFile(g.arq, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
}

func (g *Gravador) Caminho() string {
	if g == nil {
		return ""
	}
	return g.arq
}

type Diferenca struct {
	Linha  int
	Tarefa string
	Antes  string
	Depois string
}

type ResultadoReplay struct {
	Lidas      int
	Iguais     int
	Diferentes []Diferenca
	Ignoradas  []string
	Erros      []string
}

func Replay(a *Analista, arq string) (*ResultadoReplay, error) {
	f, err := os.Open(arq)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	res := &ResultadoReplay{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	ignorada := map[string]bool{}
	for n := 1; sc.Scan(); n++ {
		linha := strings.TrimSpace(sc.Text())
		if linha == "" || linha[0] != '{' {
			continue
		}
		var c Chamada
		if err := json.Unmarshal([]byte(linha), &c); err != nil {
			res.Erros = append(res.Erros, fmt.Sprintf("linha %d: %v", n, err))
			continue
		}
		res.Lidas++
		agora, suportada, err := a.redecidir(c)
		if !suportada {
			if !ignorada[c.Tarefa] {
				ignorada[c.Tarefa] = true
				res.Ignoradas = append(res.Ignoradas, c.Tarefa)
			}
			continue
		}
		if err != nil {
			res.Diferentes = append(res.Diferentes, Diferenca{
				Linha: n, Tarefa: c.Tarefa,
				Antes: normalizar(c.Decidido), Depois: "ERRO: " + err.Error(),
			})
			continue
		}
		antes, depois := normalizar(c.Decidido), normalizar(agora)
		if antes == depois {
			res.Iguais++
			continue
		}
		res.Diferentes = append(res.Diferentes, Diferenca{
			Linha: n, Tarefa: c.Tarefa, Antes: antes, Depois: depois,
		})
	}
	return res, sc.Err()
}

func (a *Analista) redecidir(c Chamada) (any, bool, error) {
	switch c.Tarefa {
	case "validar":
		a.tarefaCfg = a.cfg.Tarefas["validar"]
		var v Veredito
		if err := decodificar(c.RespostaCrua, &v); err != nil {
			return nil, true, err
		}
		a.conferirVeredito(&v, c.Entrada)
		return v, true, nil
	case "escolher":
		a.tarefaCfg = a.cfg.Tarefas["escolher"]
		var e Escolha
		if err := decodificar(c.RespostaCrua, &e); err != nil {
			return nil, true, err
		}
		a.conferirEscolha(&e)
		return e, true, nil
	case "propor":
		a.tarefaCfg = a.cfg.Tarefas["propor"]
		var p Proposta
		if err := decodificar(c.RespostaCrua, &p); err != nil {
			return nil, true, err
		}
		p.Testes = a.testesValidos(p.Testes)
		return p, true, nil
	}
	return nil, false, nil
}

func normalizar(v any) string {
	switch t := v.(type) {
	case json.RawMessage:
		var qualquer any
		if json.Unmarshal(t, &qualquer) != nil {
			return string(t)
		}
		b, err := json.Marshal(qualquer)
		if err != nil {
			return string(t)
		}
		return string(b)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	var qualquer any
	if json.Unmarshal(b, &qualquer) != nil {
		return string(b)
	}
	b2, err := json.Marshal(qualquer)
	if err != nil {
		return string(b)
	}
	return string(b2)
}

func (r *ResultadoReplay) Relatar(w io.Writer) {
	fmt.Fprintf(w, "%d decisão(ões) relidas: %d iguais, %d diferentes\n",
		r.Lidas, r.Iguais, len(r.Diferentes))
	for _, t := range r.Ignoradas {
		fmt.Fprintf(w, "  (tarefa %q não é reexecutável offline: a resposta dela é texto livre)\n", t)
	}
	for _, e := range r.Erros {
		fmt.Fprintf(w, "  linha ilegível: %s\n", e)
	}
	if len(r.Diferentes) == 0 {
		if r.Iguais > 0 {
			fmt.Fprintf(w, "\nnenhuma decisão mudou: a alteração não mexeu no que estas %d respostas produzem.\n", r.Iguais)
		}
		return
	}
	fmt.Fprintf(w, "\nO QUE MUDOU:\n")
	for _, d := range r.Diferentes {
		fmt.Fprintf(w, "\n  linha %d (%s)\n", d.Linha, d.Tarefa)
		fmt.Fprintf(w, "    antes:  %s\n", corta(d.Antes, 300))
		fmt.Fprintf(w, "    agora:  %s\n", corta(d.Depois, 300))
	}
	fmt.Fprintf(w, "\nDiferença não é erro: ela é o efeito da sua mudança, medido sobre respostas\n")
	fmt.Fprintf(w, "reais. Leia cada uma e decida se é o efeito que você queria.\n")
}

func corta(s string, n int) string {
	if len([]rune(s)) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}
