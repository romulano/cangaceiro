package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

type Resposta struct {
	Texto     string        `json:"texto"`
	Backend   string        `json:"backend"`
	Modelo    string        `json:"modelo,omitempty"`
	Duracao   time.Duration `json:"-"`
	DurMS     int64         `json:"dur_ms"`
	Bruto     string        `json:"-"`
	Tentativa int           `json:"tentativa"`

	ModeloNome string   `json:"modelo_nome,omitempty"`
	Rota       string   `json:"rota,omitempty"`
	Escalado   bool     `json:"escalado,omitempty"`
	MotivoRota string   `json:"motivo_rota,omitempty"`
	Queda      []string `json:"queda,omitempty"`
}

type Cliente struct {
	cfg  *Config
	hc   *http.Client
	masc *Mascara

	aviso func(string)
}

func (c *Cliente) ComAviso(f func(string)) *Cliente {
	c.aviso = f
	return c
}

func trocarChave(v any, chave string) any {
	switch t := v.(type) {
	case string:
		return strings.ReplaceAll(t, marcaChave, chave)
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[k] = trocarChave(x, chave)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = trocarChave(x, chave)
		}
		return out
	}
	return v
}

func NovoCliente(cfg *Config) (*Cliente, error) {
	d, err := cfg.Timeout()
	if err != nil {
		return nil, err
	}
	for _, m := range cfg.Modelos {
		if t := cfg.Backends[m.Backend].Timeout; t != "" {
			if x, err := time.ParseDuration(t); err == nil && x > d {
				d = x
			}
		}
	}
	c := &Cliente{cfg: cfg, hc: &http.Client{Timeout: d}}
	if cfg.mascararIP() {
		c.masc = NovaMascara()
	}
	return c, nil
}

func (c *Cliente) Perguntar(ctx context.Context, tarefa, sistema, prompt string) (*Resposta, error) {
	return c.PerguntarRota(ctx, tarefa, tarefa, sistema, prompt, "")
}

func (c *Cliente) perguntarAtivo(ctx context.Context, tarefa, sistema, prompt string) (*Resposta, error) {
	return c.comTentativas(ctx, func() (*Resposta, error) {
		return c.uma(ctx, c.cfg.Backend, c.cfg.Ativo(), nil, tarefa, sistema, prompt)
	})
}

func (c *Cliente) comTentativas(ctx context.Context, f func() (*Resposta, error)) (*Resposta, error) {
	tentativas := c.cfg.Limites.Tentativas
	if tentativas < 1 {
		tentativas = 1
	}
	var ultimo error
	for i := 1; i <= tentativas; i++ {
		r, err := f()
		if err == nil {
			r.Tentativa = i
			return r, nil
		}
		ultimo = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, ultimo
}

func (c *Cliente) truncarPrompt(prompt string) string {
	if n := c.cfg.Limites.MaxPromptChar; n > 0 && len(prompt) > n {
		return prompt[:n/2] + "\n\n[…recorte: o corpo era grande demais…]\n\n" + prompt[len(prompt)-n/2:]
	}
	return prompt
}

func (c *Cliente) uma(ctx context.Context, nomeBackend string, b Backend, m *Modelo, tarefa, sistema, prompt string) (*Resposta, error) {
	prompt = c.truncarPrompt(prompt)
	inicio := time.Now()
	var bruto string
	var err error
	switch b.Tipo {
	case "http":
		bruto, err = c.comRodizio(ctx, b, m, tarefa, sistema, prompt)
	case "comando":
		bruto, err = c.viaComando(ctx, b, tarefa, sistema, prompt)
	default:
		return nil, fmt.Errorf("backend %q: tipo %q", nomeBackend, b.Tipo)
	}
	if err != nil {
		return nil, err
	}
	texto, err := extrairTexto(bruto, b.Resposta)
	if err != nil {
		return nil, err
	}
	modelo := modeloDe(b, c.cfg.Tarefas[tarefa])
	if m != nil && m.Modelo != "" {
		modelo = m.Modelo
	}
	return &Resposta{
		Texto: texto, Backend: nomeBackend, Modelo: modelo,
		Duracao: time.Since(inicio), DurMS: time.Since(inicio).Milliseconds(), Bruto: bruto,
	}, nil
}

const marcaChave = "{{chave}}"

func (c *Cliente) comRodizio(ctx context.Context, b Backend, m *Modelo, tarefa, sistema, prompt string) (string, error) {
	pool := NovoPool(c.cfg, b)
	if pool == nil {
		return c.viaHTTP(ctx, b, m, tarefa, sistema, prompt, "")
	}
	var ultimo error
	ultimoNome := ""
	for _, i := range pool.Ordem() {
		bruto, err := c.viaHTTP(ctx, b, m, tarefa, sistema, prompt, pool.Chave(i))
		if err == nil {
			pool.Liberar(i)
			return bruto, nil
		}
		var ech *erroDeChave
		if !errors.As(err, &ech) {
			return "", err
		}
		pool.Recusar(i, ech.motivo, ech.err.Error())
		ultimoNome = pool.Nome(i)
		if c.aviso != nil {
			c.aviso(fmt.Sprintf("chave %s fora por %s (%s) — tentando a seguinte",
				pool.Nome(i), ech.motivo, primeirasLinhas(ech.err.Error(), 1)))
		}
		ultimo = err
	}
	return "", fmt.Errorf("as %d chave(s) do backend foram recusadas; a última (%s): %w",
		pool.Len(), ultimoNome, ultimo)
}

func (c *Cliente) viaHTTP(ctx context.Context, b Backend, m *Modelo, tarefa, sistema, prompt, chave string) (string, error) {
	corpo := aplicarMarcadores(b.Corpo, sistema, prompt).(map[string]any)
	aplicarTarefa(corpo, c.cfg.Tarefas[tarefa])
	if m != nil {
		for k, v := range m.Corpo {
			corpo[k] = v
		}
		if m.Modelo != "" {
			corpo["model"] = m.Modelo
		}
	}
	ajustarPrazoDoJob(ctx, corpo, b)

	if chave != "" {
		corpo = trocarChave(corpo, chave).(map[string]any)
	}
	payload, err := json.Marshal(corpo)
	if err != nil {
		return "", fmt.Errorf("montar corpo: %w", err)
	}
	metodo := b.Metodo
	if metodo == "" {
		metodo = "POST"
	}
	req, err := http.NewRequestWithContext(ctx, metodo, b.URL, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	if len(b.Headers) == 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range b.Headers {
		req.Header.Set(k, expandirEnv(strings.ReplaceAll(v, marcaChave, chave)))
	}
	res, err := c.hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("%s: %w", b.URL, err)
	}
	defer res.Body.Close()

	max := c.cfg.Limites.MaxSaidaBytes
	if max <= 0 {
		max = 1 << 20
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, int64(max)))
	if err != nil {
		return "", err
	}
	if res.StatusCode >= 400 {
		err := fmt.Errorf("%s devolveu HTTP %d: %s", b.URL, res.StatusCode, primeirasLinhas(string(body), 3))
		if chave != "" {
			if motivo := motivoDaRecusa(res.StatusCode, string(body)); motivo != "" {
				return "", &erroDeChave{motivo: motivo, err: err}
			}
		}
		return "", err
	}
	return c.seguirTicket(ctx, b, string(body))
}

func ajustarPrazoDoJob(ctx context.Context, corpo map[string]any, b Backend) {
	if b.Agendamento == nil {
		return
	}
	if v, ok := corpo["agendar"].(bool); !ok || !v {
		return
	}
	prazo, tem := ctx.Deadline()
	if !tem {
		return
	}
	sobra := int(time.Until(prazo).Seconds())
	if sobra < 1 {
		sobra = 1
	}
	if atual, ok := numeroDe(corpo["job_seconds"]); ok && atual <= sobra {
		return
	}
	corpo["job_seconds"] = sobra
}

func numeroDe(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	}
	return 0, false
}

func (c *Cliente) seguirTicket(ctx context.Context, b Backend, corpo string) (string, error) {
	ag := b.Agendamento
	if ag == nil || ag.URL == "" || ag.CampoEstado == "" {
		return corpo, nil
	}
	intervalo := 10 * time.Second
	if ag.Intervalo != "" {
		d, err := time.ParseDuration(ag.Intervalo)
		if err != nil {
			return "", fmt.Errorf("agendamento.intervalo %q: %w", ag.Intervalo, err)
		}
		intervalo = d
	}
	consultas := 0
	for pendenteEm(corpo, ag) {
		id, ok := textoEm(corpo, ag.CampoID)
		if !ok || id == "" {
			return "", fmt.Errorf("o servidor devolveu um ticket sem %q: %s",
				ag.CampoID, primeirasLinhas(corpo, 3))
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("o trabalho %s ainda não terminou e o prazo acabou (%d consulta(s)): %w",
				id, consultas, ctx.Err())
		case <-time.After(intervalo):
		}
		var err error
		corpo, err = c.consultar(ctx, b, strings.ReplaceAll(ag.URL, "{{id}}", id))
		if err != nil {
			return "", err
		}
		consultas++
	}
	return corpo, nil
}

func (c *Cliente) consultar(ctx context.Context, b Backend, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return "", err
	}
	for k, v := range b.Headers {
		if !strings.EqualFold(k, "Content-Type") {
			req.Header.Set(k, expandirEnv(v))
		}
	}
	res, err := c.hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("%s: %w", url, err)
	}
	defer res.Body.Close()
	max := c.cfg.Limites.MaxSaidaBytes
	if max <= 0 {
		max = 1 << 20
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, int64(max)))
	if err != nil {
		return "", err
	}
	if res.StatusCode >= 400 {
		return "", fmt.Errorf("%s devolveu HTTP %d: %s", url, res.StatusCode, primeirasLinhas(string(body), 3))
	}
	return string(body), nil
}

func pendenteEm(corpo string, ag *Agendamento) bool {
	v, ok := textoEm(corpo, ag.CampoEstado)
	return ok && v == ag.ValorPendente
}

func textoEm(corpo, cam string) (string, bool) {
	if cam == "" {
		return "", false
	}
	var doc any
	if err := json.Unmarshal([]byte(strings.TrimSpace(corpo)), &doc); err != nil {
		return "", false
	}
	v, ok := caminho(doc, cam)
	if !ok || v == nil {
		return "", false
	}
	return strings.TrimSpace(fmt.Sprint(v)), true
}

func (c *Cliente) viaComando(ctx context.Context, b Backend, tarefa, sistema, prompt string) (string, error) {
	argv := make([]string, len(b.Argv))
	for i, a := range b.Argv {
		argv[i] = substituir(a, sistema, prompt)
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = b.Dir
	if b.Stdin != "" {
		cmd.Stdin = strings.NewReader(substituir(b.Stdin, sistema, prompt))
	}
	cmd.Env = os.Environ()
	for k, v := range b.Env {
		cmd.Env = append(cmd.Env, k+"="+expandirEnv(v))
	}
	var out, errs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errs
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s: %w: %s", argv[0], err, primeirasLinhas(errs.String(), 3))
	}
	return out.String(), nil
}

func aplicarMarcadores(v any, sistema, prompt string) any {
	switch t := v.(type) {
	case string:
		return substituir(t, sistema, prompt)
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[k] = aplicarMarcadores(x, sistema, prompt)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = aplicarMarcadores(x, sistema, prompt)
		}
		return out
	}
	return v
}

func substituir(s, sistema, prompt string) string {
	s = strings.ReplaceAll(s, "{{sistema}}", sistema)
	s = strings.ReplaceAll(s, "{{prompt}}", prompt)
	return expandirEnv(s)
}

func expandirEnv(s string) string {
	for {
		i := strings.Index(s, "{{env:")
		if i < 0 {
			return s
		}
		j := strings.Index(s[i:], "}}")
		if j < 0 {
			return s
		}
		nome := s[i+6 : i+j]
		s = s[:i] + os.Getenv(nome) + s[i+j+2:]
	}
}

func aplicarTarefa(corpo map[string]any, t Tarefa) {
	for k, v := range t.Corpo {
		corpo[k] = v
	}
	if t.Modelo != "" {
		corpo["model"] = t.Modelo
	}
	if t.Temperatura <= 0 {
		return
	}
	if _, temOptions := corpo["options"]; temOptions {
		if op, ok := corpo["options"].(map[string]any); ok {
			op["temperature"] = t.Temperatura
			return
		}
	}
	if _, temRaiz := corpo["temperature"]; temRaiz {
		corpo["temperature"] = t.Temperatura
	}
}

func modeloDe(b Backend, t Tarefa) string {
	if t.Modelo != "" {
		return t.Modelo
	}
	if m, ok := b.Corpo["model"].(string); ok {
		return m
	}
	return ""
}

func extrairTexto(bruto string, mapa RespostaMapa) (string, error) {
	t := strings.TrimSpace(bruto)
	if t == "" {
		return "", fmt.Errorf("a IA devolveu resposta vazia")
	}
	if !strings.HasPrefix(t, "{") && !strings.HasPrefix(t, "[") {
		return t, nil
	}
	var doc any
	if err := json.Unmarshal([]byte(t), &doc); err != nil {
		return t, nil
	}
	if mapa.Erro != "" {
		if v, ok := caminho(doc, mapa.Erro); ok {
			if s := strings.TrimSpace(fmt.Sprint(v)); s != "" && s != "<nil>" {
				return "", fmt.Errorf("a IA respondeu com erro: %s", s)
			}
		}
	}
	if mapa.OK != "" {
		if v, ok := caminho(doc, mapa.OK); ok {
			if b, eh := v.(bool); eh && !b {
				return "", fmt.Errorf("a IA respondeu ok=false")
			}
		}
	}
	v, ok := caminho(doc, mapa.Texto)
	if !ok {
		return "", fmt.Errorf("campo %q não existe na resposta (ajuste `resposta.texto` no config); veio: %s",
			mapa.Texto, primeirasLinhas(t, 3))
	}
	s, eh := v.(string)
	if !eh {
		b, _ := json.Marshal(v)
		return string(b), nil
	}
	return s, nil
}

func caminho(doc any, cam string) (any, bool) {
	atual := doc
	for _, parte := range strings.Split(cam, ".") {
		switch t := atual.(type) {
		case map[string]any:
			v, ok := t[parte]
			if !ok {
				return nil, false
			}
			atual = v
		case []any:
			i, err := strconv.Atoi(parte)
			if err != nil || i < 0 || i >= len(t) {
				return nil, false
			}
			atual = t[i]
		default:
			return nil, false
		}
	}
	return atual, true
}

func primeirasLinhas(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	if len(l) > n {
		l = append(l[:n], "…")
	}
	return strings.Join(l, " | ")
}
