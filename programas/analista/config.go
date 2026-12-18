package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const configSchema = 1

type Config struct {
	Schema   int                `json:"schema"`
	Backend  string             `json:"backend"`
	Backends map[string]Backend `json:"backends"`
	Limites  Limites            `json:"limites"`
	Politica Politica           `json:"politica"`
	Tarefas  map[string]Tarefa  `json:"tarefas"`

	Modelos    map[string]Modelo `json:"modelos,omitempty"`
	Roteamento *Roteamento       `json:"roteamento,omitempty"`

	Privacidade Privacidade `json:"privacidade,omitempty"`

	Chaves ChavesCfg `json:"chaves,omitempty"`

	Arquivo string `json:"-"`
}

type Modelo struct {
	Backend string         `json:"backend"`
	Modelo  string         `json:"modelo,omitempty"`
	Corpo   map[string]any `json:"corpo,omitempty"`
	Descr   string         `json:"descr,omitempty"`
}

type Roteamento struct {
	Classificador string            `json:"classificador,omitempty"`
	Pesado        string            `json:"pesado,omitempty"`
	Fixo          map[string]string `json:"fixo,omitempty"`
	EscalarSe     EscalarSe         `json:"escalar_se,omitempty"`
	Queda         []string          `json:"queda,omitempty"`
}

type EscalarSe struct {
	ConfiancaAbaixo float64 `json:"confianca_abaixo,omitempty"`
	SevMinima       string  `json:"sev_minima,omitempty"`
}

type Backend struct {
	Tipo string `json:"tipo"`

	URL     string            `json:"url,omitempty"`
	Metodo  string            `json:"metodo,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`

	Corpo map[string]any `json:"corpo,omitempty"`

	ChavesEnv []string `json:"chaves_env,omitempty"`

	Argv  []string          `json:"argv,omitempty"`
	Stdin string            `json:"stdin,omitempty"`
	Env   map[string]string `json:"env,omitempty"`
	Dir   string            `json:"dir,omitempty"`

	Resposta RespostaMapa `json:"resposta"`

	Timeout string `json:"timeout,omitempty"`

	Agendamento *Agendamento `json:"agendamento,omitempty"`
}

type Agendamento struct {
	CampoEstado   string `json:"campo_estado"`
	ValorPendente string `json:"valor_pendente"`

	CampoID string `json:"campo_id"`
	URL     string `json:"url"`

	Intervalo string `json:"intervalo,omitempty"`
}

func (a *Agendamento) valida(nome string) error {
	if a == nil {
		return nil
	}
	for campo, v := range map[string]string{
		"campo_estado":   a.CampoEstado,
		"valor_pendente": a.ValorPendente,
		"campo_id":       a.CampoID,
		"url":            a.URL,
	} {
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("backend %q: `agendamento.%s` vazio", nome, campo)
		}
	}
	if !strings.Contains(a.URL, "{{id}}") {
		return fmt.Errorf("backend %q: `agendamento.url` não contém {{id}} — "+
			"toda consulta iria para o mesmo lugar", nome)
	}
	if a.Intervalo != "" {
		if _, err := time.ParseDuration(a.Intervalo); err != nil {
			return fmt.Errorf("backend %q: `agendamento.intervalo` %q: %w", nome, a.Intervalo, err)
		}
	}
	return nil
}

type RespostaMapa struct {
	Texto string `json:"texto"`
	Erro  string `json:"erro,omitempty"`
	OK    string `json:"ok,omitempty"`
}

type Limites struct {
	Timeout       string `json:"timeout"`
	MaxSaidaBytes int    `json:"max_saida_bytes"`
	Tentativas    int    `json:"tentativas"`
	MaxPromptChar int    `json:"max_prompt_chars"`
}

type Politica struct {
	FerramentasPermitidas []string `json:"ferramentas_permitidas,omitempty"`

	TaxaMaxima int `json:"taxa_maxima"`

	Escopo []string `json:"escopo,omitempty"`

	PermitirSSH bool `json:"permitir_ssh,omitempty"`

	ClassesForaDeEscopo []string `json:"classes_fora_de_escopo"`

	SegredosPublicos []string `json:"segredos_publicos,omitempty"`
}

type Tarefa struct {
	SistemaExtra string  `json:"sistema_extra,omitempty"`
	Temperatura  float64 `json:"temperatura,omitempty"`
	Modelo       string  `json:"modelo,omitempty"`
	Desligada    bool    `json:"desligada,omitempty"`

	Corpo map[string]any `json:"corpo,omitempty"`
}

func ConfigPadrao() *Config {
	return &Config{
		Schema:  configSchema,
		Backend: "hermes",
		Backends: map[string]Backend{
			"hermes": {
				Tipo:    "http",
				URL:     "http://127.0.0.1:8765/v1/chat/completions",
				Metodo:  "POST",
				Headers: map[string]string{"Content-Type": "application/json"},
				Corpo: map[string]any{
					"model":       "claude-code",
					"temperature": 0,
					"messages": []any{
						map[string]any{"role": "system", "content": "{{sistema}}"},
						map[string]any{"role": "user", "content": "{{prompt}}"},
					},
				},
				Resposta: RespostaMapa{Texto: "choices.0.message.content", Erro: "error.message"},
				Timeout:  "300s",
				Agendamento: &Agendamento{
					CampoEstado:   "status",
					ValorPendente: "executando",
					CampoID:       "id",
					URL:           "http://127.0.0.1:8765/jobs/{{id}}",
					Intervalo:     "10s",
				},
			},
			"hermes-run": {
				Tipo:    "http",
				URL:     "http://127.0.0.1:8765/run",
				Metodo:  "POST",
				Headers: map[string]string{"Content-Type": "application/json"},
				Corpo: map[string]any{
					"prompt":           "{{sistema}}\n\n{{prompt}}",
					"permission_mode":  "plan",
					"max_turns":        3,
					"timeout_seconds":  240,
					"disallowed_tools": []any{"Bash", "Write", "Edit", "NotebookEdit"},
				},
				Resposta: RespostaMapa{Texto: "result", Erro: "raw.stderr", OK: "ok"},
				Timeout:  "300s",
			},
			"ollama": {
				Tipo:    "http",
				URL:     "http://127.0.0.1:11434/api/chat",
				Metodo:  "POST",
				Headers: map[string]string{"Content-Type": "application/json"},
				Corpo: map[string]any{
					"model":  "qwen2.5-coder:14b",
					"stream": false,
					"messages": []any{
						map[string]any{"role": "system", "content": "{{sistema}}"},
						map[string]any{"role": "user", "content": "{{prompt}}"},
					},
					"options": map[string]any{"temperature": 0.1},
				},
				Resposta: RespostaMapa{Texto: "message.content", Erro: "error"},
				Timeout:  "180s",
			},
			"openai": {
				Tipo:   "http",
				URL:    "http://127.0.0.1:1234/v1/chat/completions",
				Metodo: "POST",
				Headers: map[string]string{
					"Content-Type":  "application/json",
					"Authorization": "Bearer {{env:IA_API_KEY}}",
				},
				Corpo: map[string]any{
					"model":       "local",
					"temperature": 0.1,
					"messages": []any{
						map[string]any{"role": "system", "content": "{{sistema}}"},
						map[string]any{"role": "user", "content": "{{prompt}}"},
					},
				},
				Resposta: RespostaMapa{Texto: "choices.0.message.content", Erro: "error.message"},
				Timeout:  "180s",
			},
			"comando": {
				Tipo:     "comando",
				Argv:     []string{"ollama", "run", "qwen2.5-coder:14b"},
				Stdin:    "{{sistema}}\n\n{{prompt}}",
				Resposta: RespostaMapa{Texto: "stdout"},
				Timeout:  "300s",
			},
		},
		Limites: Limites{
			Timeout: "180s", MaxSaidaBytes: 262144, Tentativas: 2, MaxPromptChar: 60000,
		},
		Politica: Politica{
			TaxaMaxima: 20,
			ClassesForaDeEscopo: []string{
				"falta de cabeçalho de segurança (HSTS, CSP, X-Frame-Options)",
				"SPF/DMARC/DKIM ausente ou fraco",
				"self-XSS",
				"CSRF em ação sem impacto",
				"clickjacking em página sem estado",
				"rate limit ausente em endpoint público",
				"versão de software desatualizada sem prova de exploração",
				"ataque que exige MITM ou acesso físico",
				"ausência de registro DNS (domínio ou subdomínio não registrado)",
				"enumeração de usuário sem impacto demonstrado",
			},
			SegredosPublicos: []string{
				"chave anon / publishable do Supabase (`sb_publishable_`, JWT com role=anon)",
				"publishable key do Stripe (`pk_live_`, `pk_test_`)",
				"DSN do Sentry",
				"API key do Google Maps / Firebase config (apiKey, authDomain, appId)",
				"client_id de OAuth (Google, GitHub, Auth0, Okta)",
				"search-only API key do Algolia, access token público do Mapbox",
				"write key do PostHog / Segment / Amplitude",
			},
		},
		Tarefas: map[string]Tarefa{
			"validar":   {Temperatura: 0},
			"auditar":   {Temperatura: 0},
			"escolher":  {Temperatura: 0.1},
			"forjar":    {Corpo: map[string]any{"agendar": true, "job_seconds": 1800}},
			"propor":    {Temperatura: 0.3},
			"provar":    {Temperatura: 0.1},
			"relatorio": {Temperatura: 0.1, Corpo: map[string]any{"agendar": true, "job_seconds": 600}},
		},
	}
}

func CarregarConfig(caminho string, explicito bool) (*Config, error) {
	c := ConfigPadrao()
	if caminho == "" {
		if p := procurarConfig(); p != "" {
			caminho, explicito = p, false
		} else {
			return c, nil
		}
	}
	b, err := os.ReadFile(caminho)
	if err != nil {
		if os.IsNotExist(err) && !explicito {
			return c, nil
		}
		return nil, fmt.Errorf("config %s: %w", caminho, err)
	}
	var lido Config
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&lido); err != nil {
		return nil, fmt.Errorf("config %s: %w", caminho, err)
	}
	if lido.Schema != 0 && lido.Schema != configSchema {
		return nil, fmt.Errorf("config %s: schema %d desconhecido (esperado %d)",
			caminho, lido.Schema, configSchema)
	}
	mesclar(c, &lido)
	c.Arquivo = caminho
	return c, c.Valida()
}

func mesclar(base, novo *Config) {
	if novo.Backend != "" {
		base.Backend = novo.Backend
	}
	for nome, b := range novo.Backends {
		base.Backends[nome] = b
	}
	if novo.Limites.Timeout != "" {
		base.Limites.Timeout = novo.Limites.Timeout
	}
	if novo.Limites.MaxSaidaBytes > 0 {
		base.Limites.MaxSaidaBytes = novo.Limites.MaxSaidaBytes
	}
	if novo.Limites.Tentativas > 0 {
		base.Limites.Tentativas = novo.Limites.Tentativas
	}
	if novo.Limites.MaxPromptChar > 0 {
		base.Limites.MaxPromptChar = novo.Limites.MaxPromptChar
	}
	if len(novo.Politica.FerramentasPermitidas) > 0 {
		base.Politica.FerramentasPermitidas = novo.Politica.FerramentasPermitidas
	}
	if novo.Politica.TaxaMaxima > 0 {
		base.Politica.TaxaMaxima = novo.Politica.TaxaMaxima
	}
	if len(novo.Politica.Escopo) > 0 {
		base.Politica.Escopo = novo.Politica.Escopo
	}
	if len(novo.Politica.ClassesForaDeEscopo) > 0 {
		base.Politica.ClassesForaDeEscopo = novo.Politica.ClassesForaDeEscopo
	}
	if len(novo.Politica.SegredosPublicos) > 0 {
		base.Politica.SegredosPublicos = novo.Politica.SegredosPublicos
	}
	for nome, t := range novo.Tarefas {
		base.Tarefas[nome] = t
	}
	if len(novo.Modelos) > 0 {
		base.Modelos = novo.Modelos
	}
	if novo.Roteamento != nil {
		base.Roteamento = novo.Roteamento
	}
	if novo.Privacidade.MascararIP != nil {
		base.Privacidade.MascararIP = novo.Privacidade.MascararIP
	}
	if novo.Chaves != (ChavesCfg{}) {
		base.Chaves = novo.Chaves
	}
}

func procurarConfig() string {
	if v := strings.TrimSpace(os.Getenv("ANALISTA_CONFIG")); v != "" {
		return v
	}
	cand := []string{"analista.json"}
	if exe, err := os.Executable(); err == nil {
		cand = append(cand, filepath.Join(filepath.Dir(exe), "analista.json"))
	}
	for _, p := range cand {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

func (c *Config) Valida() error {
	b, ok := c.Backends[c.Backend]
	if !ok {
		return fmt.Errorf("backend %q não está em `backends`", c.Backend)
	}
	if err := validarBackend(c.Backend, b); err != nil {
		return err
	}
	if _, err := c.Timeout(); err != nil {
		return err
	}
	return c.validarRoteamento()
}

func validarBackend(nome string, b Backend) error {
	switch b.Tipo {
	case "http":
		if b.URL == "" {
			return fmt.Errorf("backend %q: sem `url`", nome)
		}
		if len(b.Corpo) == 0 {
			return fmt.Errorf("backend %q: sem `corpo` — é ele que diz em qual campo o prompt entra", nome)
		}
		if !temMarcador(b.Corpo, "{{prompt}}") {
			return fmt.Errorf("backend %q: `corpo` não contém {{prompt}} em lugar nenhum — a pergunta não chegaria à IA", nome)
		}
		if err := b.Agendamento.valida(nome); err != nil {
			return err
		}
		if err := validarChaves(nome, b); err != nil {
			return err
		}
	case "comando":
		if len(b.Argv) == 0 {
			return fmt.Errorf("backend %q: sem `argv`", nome)
		}
		if !strings.Contains(b.Stdin, "{{prompt}}") && !contemMarcadorArgv(b.Argv) {
			return fmt.Errorf("backend %q: nem `stdin` nem `argv` contêm {{prompt}}", nome)
		}
	default:
		return fmt.Errorf("backend %q: tipo %q não é `http` nem `comando`", nome, b.Tipo)
	}
	if b.Resposta.Texto == "" {
		return fmt.Errorf("backend %q: `resposta.texto` vazio — sem ele não há como ler o que a IA respondeu", nome)
	}
	if b.Timeout != "" {
		if _, err := time.ParseDuration(b.Timeout); err != nil {
			return fmt.Errorf("backend %q: timeout %q: %w", nome, b.Timeout, err)
		}
	}
	return nil
}

func validarChaves(nome string, b Backend) error {
	temMarca := temMarcador(b.Headers, marcaChave) || temMarcador(b.Corpo, marcaChave)
	switch {
	case len(b.ChavesEnv) > 0 && !temMarca:
		return fmt.Errorf("backend %q: tem `chaves_env` mas nenhum %s em `headers` nem em `corpo` — "+
			"o rodízio não teria onde pôr a chave e ficaria inerte", nome, marcaChave)
	case len(b.ChavesEnv) == 0 && temMarca:
		return fmt.Errorf("backend %q: usa %s mas não declara `chaves_env` — "+
			"a requisição sairia sem credencial", nome, marcaChave)
	}
	for i, v := range b.ChavesEnv {
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("backend %q: `chaves_env[%d]` vazio", nome, i)
		}
	}
	return nil
}

func (c *Config) validarRoteamento() error {
	for nome, m := range c.Modelos {
		b, ok := c.Backends[m.Backend]
		if !ok {
			return fmt.Errorf("modelos.%s: backend %q não está em `backends`", nome, m.Backend)
		}
		if err := validarBackend(m.Backend, b); err != nil {
			return fmt.Errorf("modelos.%s: %w", nome, err)
		}
	}
	r := c.Roteamento
	if r == nil {
		return nil
	}
	if len(c.Modelos) == 0 {
		return fmt.Errorf("`roteamento` sem `modelos` cadastrados")
	}
	existe := func(campo, nome string) error {
		if nome == "" {
			return nil
		}
		if _, ok := c.Modelos[nome]; !ok {
			return fmt.Errorf("roteamento.%s: modelo %q não está em `modelos`", campo, nome)
		}
		return nil
	}
	if err := existe("classificador", r.Classificador); err != nil {
		return err
	}
	if err := existe("pesado", r.Pesado); err != nil {
		return err
	}
	if r.Classificador == "" && r.Pesado == "" && len(r.Fixo) == 0 {
		return fmt.Errorf("`roteamento` sem classificador, pesado nem fixo — nenhuma pergunta teria destino")
	}
	for rota, nome := range r.Fixo {
		if err := existe("fixo."+rota, nome); err != nil {
			return err
		}
	}
	for i, nome := range r.Queda {
		if err := existe(fmt.Sprintf("queda[%d]", i), nome); err != nil {
			return err
		}
	}
	if r.EscalarSe.SevMinima != "" && !sevValidas[r.EscalarSe.SevMinima] {
		return fmt.Errorf("roteamento.escalar_se.sev_minima %q: use info, low, med, high ou crit", r.EscalarSe.SevMinima)
	}
	if c := r.EscalarSe.ConfiancaAbaixo; c < 0 || c > 1 {
		return fmt.Errorf("roteamento.escalar_se.confianca_abaixo %v: tem de estar entre 0 e 1", c)
	}
	return nil
}

func (c *Config) Ativo() Backend { return c.Backends[c.Backend] }

func (c *Config) Timeout() (time.Duration, error) {
	s := c.Ativo().Timeout
	if s == "" {
		s = c.Limites.Timeout
	}
	if s == "" {
		return 180 * time.Second, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("timeout %q: %w", s, err)
	}
	return d, nil
}

func temMarcador(v any, marca string) bool {
	switch t := v.(type) {
	case string:
		return strings.Contains(t, marca)
	case map[string]string:
		for _, x := range t {
			if strings.Contains(x, marca) {
				return true
			}
		}
	case map[string]any:
		for _, x := range t {
			if temMarcador(x, marca) {
				return true
			}
		}
	case []any:
		for _, x := range t {
			if temMarcador(x, marca) {
				return true
			}
		}
	}
	return false
}

func contemMarcadorArgv(argv []string) bool {
	for _, a := range argv {
		if strings.Contains(a, "{{prompt}}") {
			return true
		}
	}
	return false
}
