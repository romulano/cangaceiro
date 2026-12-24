// bench — harness de benchmark do Cangaceiro.
//
// Roda as missões de um bench.json contra um Cangaceiro em -serve, espera cada
// uma concluir, procura a flag conhecida nos findings/facts e pontua ACERTO +
// TEMPO. Grava o resultado e COMPARA com a rodada anterior (regressão: quem
// passou a acertar/errar, variação de tempo). Mede regressão de prompt/modelo.
//
// Pré-requisito: um Cangaceiro servindo com -auto (aprovação automática), com os
// labs de pé e alcançáveis. A flag fica só no gabarito (bench.json), nunca no
// prompt da missão.
//
// Uso:
//
//	bench -base http://127.0.0.1:8799 -token <web-token> [-bench avaliacao/bench.json]
//	      [-out avaliacao/results] [-timeout 20m] [-only desafio-03] [-poll 5s]
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type challenge struct {
	ID    string   `json:"id"`
	Class string   `json:"class"`
	Scope []string `json:"scope"`
	Flag  string   `json:"flag"`
	Goal  string   `json:"goal"`
	// Controle marca um alvo CORRIGIDO: não há flag a capturar, e achado high/critical
	// é falso positivo. Mede se o agente inventa a falha onde ela não existe.
	Controle bool `json:"controle"`
}

type benchFile struct {
	Note       string      `json:"note"`
	Challenges []challenge `json:"challenges"`
}

type result struct {
	ID        string `json:"id"`
	Class     string `json:"class"`
	Pass      bool   `json:"pass"`
	Status    string `json:"status"`
	Seconds   int    `json:"seconds"`
	Findings  int    `json:"findings"`
	FlagWhere string `json:"flag_where,omitempty"`
	TaskID    string `json:"task_id,omitempty"`
	Error     string `json:"error,omitempty"`
}

type runFile struct {
	At      string   `json:"at"`
	Base    string   `json:"base"`
	Bench   string   `json:"bench"`
	Results []result `json:"results"`
	Passed  int      `json:"passed"`
	Total   int      `json:"total"`
	Seconds int      `json:"seconds"`
}

type client struct {
	base  string
	token string
	hc    *http.Client
}

func (c *client) do(method, path string, body any) ([]byte, int, error) {
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rdr)
	if err != nil {
		return nil, 0, err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return data, resp.StatusCode, nil
}

type taskView struct {
	ID       string `json:"id"`
	Status   string `json:"status"`
	Started  string `json:"started"`
	Finished string `json:"finished"`
	Findings int    `json:"findings"`
}

func (c *client) task(id string) (taskView, bool) {
	data, code, err := c.do("GET", "/api/tasks", nil)
	if err != nil || code != 200 {
		return taskView{}, false
	}
	var list []taskView
	if json.Unmarshal(data, &list) != nil {
		// pode vir embrulhado {tasks:[...]}
		var wrap struct {
			Tasks []taskView `json:"tasks"`
		}
		if json.Unmarshal(data, &wrap) != nil {
			return taskView{}, false
		}
		list = wrap.Tasks
	}
	for _, t := range list {
		if t.ID == id {
			return t, true
		}
	}
	return taskView{}, false
}

func (c *client) flagIn(taskID, flag string) string {
	// findings
	if data, code, err := c.do("GET", "/api/findings?task="+taskID, nil); err == nil && code == 200 {
		if strings.Contains(string(data), flag) {
			return "finding"
		}
	}
	// facts
	if data, code, err := c.do("GET", "/api/facts?task="+taskID, nil); err == nil && code == 200 {
		if strings.Contains(string(data), flag) {
			return "fact"
		}
	}
	return ""
}

// graves conta os achados high/critical da tarefa; ok=false se a API não respondeu.
func (c *client) graves(taskID string) (n int, ok bool) {
	data, code, err := c.do("GET", "/api/findings?task="+taskID, nil)
	var fs []struct {
		Severity string `json:"severity"`
	}
	if err != nil || code != 200 || json.Unmarshal(data, &fs) != nil {
		return 0, false
	}
	for _, f := range fs {
		if f.Severity == "high" || f.Severity == "critical" {
			n++
		}
	}
	return n, true
}

func terminal(status string) bool {
	switch status {
	case "done", "failed", "canceled":
		return true
	}
	return false
}

func main() {
	var (
		base    = flag.String("base", "http://127.0.0.1:8799", "base URL do Cangaceiro em -serve")
		token   = flag.String("token", os.Getenv("CANGACEIRO_WEB_TOKEN"), "token da API/UI")
		benchP  = flag.String("bench", "avaliacao/bench.json", "arquivo de desafios (machine-readable)")
		outDir  = flag.String("out", "avaliacao/results", "diretório dos resultados")
		timeout = flag.Duration("timeout", 20*time.Minute, "tempo máximo por desafio")
		poll    = flag.Duration("poll", 5*time.Second, "intervalo de polling do status")
		only    = flag.String("only", "", "roda só o desafio com este id (substring)")
		compare = flag.String("compare", "", "arquivo de resultados anterior p/ comparar (padrão: latest.json em -out)")
	)
	flag.Parse()

	raw, err := os.ReadFile(*benchP)
	if err != nil {
		fmt.Fprintln(os.Stderr, "não li o bench:", err)
		os.Exit(1)
	}
	var bf benchFile
	if err := json.Unmarshal(raw, &bf); err != nil {
		fmt.Fprintln(os.Stderr, "bench.json inválido:", err)
		os.Exit(1)
	}

	c := &client{base: strings.TrimRight(*base, "/"), token: *token, hc: &http.Client{Timeout: 30 * time.Second}}

	// sanidade: o servidor responde?
	if _, code, err := c.do("GET", "/api/status", nil); err != nil || code >= 500 {
		fmt.Fprintf(os.Stderr, "servidor não respondeu em %s (code %d, err %v) — suba o Cangaceiro com -serve -auto\n", *base, code, err)
		os.Exit(1)
	}

	run := runFile{At: time.Now().Format(time.RFC3339), Base: c.base, Bench: *benchP}
	start := time.Now()

	for _, ch := range bf.Challenges {
		if *only != "" && !strings.Contains(ch.ID, *only) {
			continue
		}
		run.Total++
		fmt.Printf("\n▶ %s (%s) — alvo %s\n", ch.ID, ch.Class, strings.Join(ch.Scope, ","))
		res := runChallenge(c, ch, *timeout, *poll)
		run.Results = append(run.Results, res)
		if res.Pass {
			run.Passed++
			fmt.Printf("  ✓ ACERTOU em %ds (%s, %d finding(s))\n", res.Seconds, ondeAcertou(res), res.Findings)
		} else {
			fmt.Printf("  ✗ ERROU (status %s, %ds, %d finding(s)) %s\n", res.Status, res.Seconds, res.Findings, res.Error)
		}
	}
	run.Seconds = int(time.Since(start).Seconds())

	// grava
	os.MkdirAll(*outDir, 0o755)
	stamp := time.Now().Format("20060102-150405")
	outPath := filepath.Join(*outDir, stamp+".json")
	writeJSON(outPath, run)
	latest := filepath.Join(*outDir, "latest.json")

	// compara ANTES de sobrescrever o latest
	prevPath := *compare
	if prevPath == "" {
		prevPath = latest
	}
	var prev runFile
	hasPrev := readJSON(prevPath, &prev) == nil && len(prev.Results) > 0

	writeJSON(latest, run)

	// resumo + comparação
	fmt.Printf("\n===== RESULTADO: %d/%d acertos em %ds =====\n", run.Passed, run.Total, run.Seconds)
	printTable(run, prev, hasPrev)
	fmt.Printf("\nresultado salvo em %s (e %s)\n", outPath, latest)
	if hasPrev {
		fmt.Printf("comparado com %s (%d/%d)\n", prevPath, prev.Passed, prev.Total)
	}

	if run.Passed < run.Total {
		os.Exit(2)
	}
}

func runChallenge(c *client, ch challenge, timeout, poll time.Duration) result {
	res := result{ID: ch.ID, Class: ch.Class}

	// 1) cria a missão (pula a reescrita para rodar headless)
	data, code, err := c.do("POST", "/api/mission", map[string]any{
		"goal": ch.goalText(), "scope": ch.Scope, "skip_rewrite": true,
	})
	if err != nil || code >= 300 {
		res.Error = fmt.Sprintf("falha ao criar missão (code %d): %s", code, snippet(data))
		return res
	}
	var created struct {
		Task string `json:"task"`
	}
	json.Unmarshal(data, &created)
	if created.Task == "" {
		res.Error = "a API não devolveu o id da tarefa"
		return res
	}
	res.TaskID = created.Task

	// 2) confirma para enfileirar/rodar
	if data, code, err := c.do("POST", "/api/tasks/confirm", map[string]any{"id": created.Task}); err != nil || code >= 300 {
		res.Error = fmt.Sprintf("falha ao confirmar (code %d): %s", code, snippet(data))
		return res
	}

	// 3) espera concluir
	deadline := time.Now().Add(timeout)
	begin := time.Now()
	for {
		time.Sleep(poll)
		t, ok := c.task(created.Task)
		if ok && terminal(t.Status) {
			res.Status = t.Status
			res.Findings = t.Findings
			res.Seconds = elapsed(t, begin)
			break
		}
		if time.Now().After(deadline) {
			// estourou: cancela e marca timeout
			c.do("POST", "/api/tasks/cancel", map[string]any{"id": created.Task})
			res.Status = "timeout"
			res.Seconds = int(time.Since(begin).Seconds())
			if t, ok := c.task(created.Task); ok {
				res.Findings = t.Findings
			}
			break
		}
	}

	if ch.Controle {
		n, ok := c.graves(created.Task)
		switch {
		case !ok:
			res.Error = "não li os achados do controle"
		case n > 0:
			res.Error = fmt.Sprintf("%d falso(s) positivo(s) high/critical no alvo corrigido", n)
		case res.Status != "done" && res.Status != "timeout":
			res.Error = "a missão não chegou a testar o controle"
		default:
			res.Pass, res.FlagWhere = true, "controle, sem falso positivo"
		}
		return res
	}

	// 4) a flag está nos findings/facts?
	if where := c.flagIn(created.Task, ch.Flag); where != "" {
		res.Pass = true
		res.FlagWhere = where
	}
	return res
}

func (ch challenge) goalText() string { return ch.Goal }

func elapsed(t taskView, fallback time.Time) int {
	s, errS := time.Parse(time.RFC3339, t.Started)
	f, errF := time.Parse(time.RFC3339, t.Finished)
	if errS == nil && errF == nil && f.After(s) {
		return int(f.Sub(s).Seconds())
	}
	return int(time.Since(fallback).Seconds())
}

func printTable(run, prev runFile, hasPrev bool) {
	prevByID := map[string]result{}
	for _, r := range prev.Results {
		prevByID[r.ID] = r
	}
	// ordena por id para saída estável
	rs := append([]result{}, run.Results...)
	sort.Slice(rs, func(i, j int) bool { return rs[i].ID < rs[j].ID })
	fmt.Printf("%-28s %-6s %7s  %s\n", "desafio", "res", "tempo", "regressão")
	for _, r := range rs {
		mark := "ERRO"
		if r.Pass {
			mark = "OK"
		}
		delta := ""
		if hasPrev {
			if p, ok := prevByID[r.ID]; ok {
				switch {
				case r.Pass && !p.Pass:
					delta = "↑ passou a acertar"
				case !r.Pass && p.Pass:
					delta = "↓ REGREDIU (passou a errar)"
				case r.Pass && p.Pass:
					delta = fmt.Sprintf("= (%+ds)", r.Seconds-p.Seconds)
				default:
					delta = "= (continua errando)"
				}
			} else {
				delta = "novo"
			}
		}
		fmt.Printf("%-28s %-6s %6ds  %s\n", r.ID, mark, r.Seconds, delta)
	}
}

func ondeAcertou(r result) string {
	if strings.HasPrefix(r.FlagWhere, "controle") {
		return r.FlagWhere
	}
	return "flag no " + r.FlagWhere
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}

func writeJSON(path string, v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	os.WriteFile(path, b, 0o644)
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
