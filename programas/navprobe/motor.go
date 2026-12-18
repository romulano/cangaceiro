package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type Execucao struct {
	Cenario   *Cenario
	Rodou     bool
	Pulado    string
	Confirmou bool
	Vars      map[string]any
	Erro      error
	Duracao   time.Duration

	Interrompido string
}

type Runner struct {
	hub       *Hub
	escopo    *Escopo
	alvo      string
	intrusivo bool
	timeout   time.Duration
	log       func(formato string, args ...any)
}

func (r *Runner) Rodar(c *Cenario, fatos map[string]bool) *Execucao {
	inicio := time.Now()
	ex := &Execucao{Cenario: c, Vars: map[string]any{}}
	defer func() { ex.Duracao = time.Since(inicio) }()

	if c.Quando.Intrusivo && !r.intrusivo {
		ex.Pulado = "cenário escreve no alvo e -intrusivo não foi passado"
		return ex
	}
	for _, ft := range c.Quando.RequerFato {
		if !fatos[ft] {
			ex.Pulado = fmt.Sprintf("requer o fato %q, que o motor não registrou neste alvo", ft)
			return ex
		}
	}

	ex.Rodou = true
	var tab float64
	fecharAba := func() {
		if tab != 0 {
			_, _ = r.hub.Chamar("close_page", map[string]any{"tabId": tab}, 10*time.Second)
		}
	}
	defer fecharAba()

	for i, p := range c.Passos {
		if p.PararSe != "" && !verdade(ex.Vars[p.PararSe]) {
			ex.Interrompido = fmt.Sprintf("parou no passo %d (%s): %s é falso", i+1, p.Acao, p.PararSe)
			if d := descrDoPasso(c, p.PararSe); d != "" {
				ex.Interrompido += " — " + d
			}
			return ex
		}
		val, novaTab, err := r.passo(p, tab)
		if err != nil {
			ex.Erro = fmt.Errorf("passo %d (%s): %w", i+1, p.Acao, err)
			return ex
		}
		if novaTab != 0 {
			tab = novaTab
		}
		if p.Nome != "" {
			ex.Vars[p.Nome] = val
		}
	}

	ex.Confirmou = verdade(ex.Vars[c.Confirma.Se])
	return ex
}

func (r *Runner) passo(p Passo, tab float64) (any, float64, error) {
	params := map[string]any{}
	if tab != 0 {
		params["tabId"] = tab
	}

	switch p.Acao {
	case "abrir":
		u := r.expandir(p.URL)
		if _, err := r.escopo.Checa(u); err != nil {
			return nil, 0, err
		}
		var res struct {
			TabID float64 `json:"tabId"`
			URL   string  `json:"url"`
		}
		if err := r.hub.ChamarEm("new_page", map[string]any{"url": u, "active": false}, r.timeout, &res); err != nil {
			return nil, 0, err
		}
		if err := r.confereDestino(res.TabID, u); err != nil {
			_, _ = r.hub.Chamar("close_page", map[string]any{"tabId": res.TabID}, 5*time.Second)
			return nil, 0, err
		}
		return res.URL, res.TabID, nil

	case "navegar":
		u := r.expandir(p.URL)
		if _, err := r.escopo.Checa(u); err != nil {
			return nil, 0, err
		}
		params["url"] = u
		var res struct {
			URL string `json:"url"`
		}
		if err := r.hub.ChamarEm("navigate_page", params, r.timeout, &res); err != nil {
			return nil, 0, err
		}
		if err := r.confereDestino(tab, u); err != nil {
			return nil, 0, err
		}
		return res.URL, 0, nil

	case "esperar_rede":
		if p.MS > 0 {
			params["idleMs"] = p.MS
		}
		params["timeout"] = int(r.timeout / time.Millisecond)
		_, err := r.hub.Chamar("wait_for_network_idle", params, r.timeout+5*time.Second)
		return nil, 0, err

	case "esperar":
		ms := p.MS
		if ms <= 0 {
			ms = 500
		}
		time.Sleep(time.Duration(ms) * time.Millisecond)
		return nil, 0, nil

	case "destravar", "limpar_sessao":
		js := jsDestravar
		if p.Acao == "limpar_sessao" {
			js = jsLimparSessaoForjada
		}
		params["function"] = js
		var res struct {
			OK    bool            `json:"ok"`
			Value json.RawMessage `json:"value"`
			Error string          `json:"error"`
		}
		if err := r.hub.ChamarEm("evaluate_script", params, r.timeout+15*time.Second, &res); err != nil {
			return nil, 0, err
		}
		if !res.OK && res.Error != "" {
			return nil, 0, fmt.Errorf("manobra falhou na página: %s", res.Error)
		}
		var v any
		if len(res.Value) > 0 {
			_ = json.Unmarshal(res.Value, &v)
		}
		return v, 0, nil

	case "avaliar":
		params["function"] = r.expandir(p.JS)
		var res struct {
			OK    bool            `json:"ok"`
			Value json.RawMessage `json:"value"`
			Error string          `json:"error"`
		}
		if err := r.hub.ChamarEm("evaluate_script", params, r.timeout, &res); err != nil {
			return nil, 0, err
		}
		if !res.OK && res.Error != "" {
			return nil, 0, fmt.Errorf("script falhou na página: %s", res.Error)
		}
		var v any
		if len(res.Value) > 0 {
			_ = json.Unmarshal(res.Value, &v)
		}
		return v, 0, nil

	case "preencher":
		params["selector"] = p.Seletor
		params["value"] = r.expandir(p.Valor)
		_, err := r.hub.Chamar("fill", params, r.timeout)
		return nil, 0, err

	case "clicar":
		params["selector"] = p.Seletor
		_, err := r.hub.Chamar("click", params, r.timeout)
		return nil, 0, err

	case "snapshot":
		var res struct {
			Snapshot string `json:"snapshot"`
		}
		params["maxNodes"] = 300
		if err := r.hub.ChamarEm("take_snapshot", params, r.timeout, &res); err != nil {
			return nil, 0, err
		}
		return res.Snapshot, 0, nil

	case "conteudo":
		if p.Formato != "" {
			params["format"] = p.Formato
		}
		var res any
		if err := r.hub.ChamarEm("get_content", params, r.timeout, &res); err != nil {
			return nil, 0, err
		}
		return res, 0, nil

	case "rede":
		var res any
		if err := r.hub.ChamarEm("list_network_requests", params, r.timeout, &res); err != nil {
			return nil, 0, err
		}
		return res, 0, nil

	case "console":
		var res any
		if err := r.hub.ChamarEm("list_console_messages", params, r.timeout, &res); err != nil {
			return nil, 0, err
		}
		return res, 0, nil

	case "fechar":
		if tab != 0 {
			_, _ = r.hub.Chamar("close_page", map[string]any{"tabId": tab}, 10*time.Second)
		}
		return nil, 0, nil
	}
	return nil, 0, fmt.Errorf("ação desconhecida: %s", p.Acao)
}

func (r *Runner) confereDestino(tab float64, pedida string) error {
	var res struct {
		OK    bool            `json:"ok"`
		Value json.RawMessage `json:"value"`
	}
	err := r.hub.ChamarEm("evaluate_script", map[string]any{
		"tabId": tab, "function": "() => location.href",
	}, 15*time.Second, &res)
	if err != nil {
		return fmt.Errorf("não foi possível confirmar a URL final de %s: %w", pedida, err)
	}
	var final string
	_ = json.Unmarshal(res.Value, &final)
	if final == "" || final == "about:blank" {
		return nil
	}
	if _, err := r.escopo.Checa(final); err != nil {
		return fmt.Errorf("redirect saiu do escopo: %s → %s (%w)", pedida, final, err)
	}
	return nil
}

func (r *Runner) expandir(s string) string {
	return strings.ReplaceAll(s, "{alvo}", strings.TrimRight(r.alvo, "/"))
}

func verdade(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return t == "true"
	}
	return false
}

func interpolar(texto string, vars map[string]any, alvo string) string {
	out := strings.ReplaceAll(texto, "{alvo}", strings.TrimRight(alvo, "/"))
	for _, ref := range refsDoTexto(texto) {
		v, ok := vars[ref]
		if !ok {
			continue
		}
		out = strings.ReplaceAll(out, "{"+ref+"}", resumoValor(v))
	}
	return out
}

func resumoValor(v any) string {
	switch t := v.(type) {
	case nil:
		return "(nada)"
	case bool:
		if t {
			return "sim"
		}
		return "não"
	case float64:
		if t == float64(int64(t)) {
			return fmt.Sprintf("%d", int64(t))
		}
		return fmt.Sprintf("%g", t)
	case string:
		if len(t) > 900 {
			return t[:880] + fmt.Sprintf("… (+%d caracteres)", len(t)-880)
		}
		return t
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	if len(b) > 300 {
		return fmt.Sprintf("%d bytes de JSON", len(b))
	}
	return string(b)
}

func descrDoPasso(c *Cenario, nome string) string {
	for _, p := range c.Passos {
		if p.Nome == nome {
			return p.Descr
		}
	}
	return ""
}
