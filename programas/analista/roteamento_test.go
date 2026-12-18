package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
)

type pontaModelos struct {
	mu        sync.Mutex
	respostas map[string]string
	chamadas  map[string]int
	sistema   map[string]string
}

func novaPonta(t *testing.T, respostas map[string]string) (*pontaModelos, string) {
	t.Helper()
	p := &pontaModelos{respostas: respostas, chamadas: map[string]int{}, sistema: map[string]string{}}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req struct {
			Model    string `json:"model"`
			Messages []struct {
				Role, Content string
			} `json:"messages"`
		}
		_ = json.Unmarshal(b, &req)
		p.mu.Lock()
		p.chamadas[req.Model]++
		if len(req.Messages) > 0 {
			p.sistema[req.Model] = req.Messages[0].Content
		}
		txt, ok := p.respostas[req.Model]
		p.mu.Unlock()
		if !ok {
			http.Error(w, "modelo fora do ar", 500)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{"content": txt}}},
		})
	}))
	t.Cleanup(s.Close)
	return p, s.URL
}

func (p *pontaModelos) n(m string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.chamadas[m]
}

func cfgRoteado(url string) *Config {
	c := ConfigPadrao()
	b := c.Backends["openai"]
	b.URL = url
	b.Headers = map[string]string{"Content-Type": "application/json"}
	b.Agendamento = nil
	c.Backends["openai"] = b
	c.Limites.Tentativas = 1
	c.Modelos = map[string]Modelo{
		"rapido": {Backend: "openai", Modelo: "m-rapido"},
		"pesado": {Backend: "openai", Modelo: "m-pesado"},
		"local":  {Backend: "openai", Modelo: "m-local"},
	}
	c.Roteamento = &Roteamento{
		Classificador: "rapido", Pesado: "pesado",
		Fixo:      map[string]string{"forjar": "pesado"},
		EscalarSe: EscalarSe{ConfiancaAbaixo: 0.7, SevMinima: "high"},
		Queda:     []string{"rapido", "pesado", "local"},
	}
	return c
}

func clienteDe(t *testing.T, c *Config) *Cliente {
	t.Helper()
	if err := c.Valida(); err != nil {
		t.Fatalf("config de teste inválido: %v", err)
	}
	cli, err := NovoCliente(c)
	if err != nil {
		t.Fatal(err)
	}
	return cli
}

func TestRotaFixaVaiDiretoAoPesado(t *testing.T) {
	p, url := novaPonta(t, map[string]string{"m-rapido": `{"x":1}`, "m-pesado": `{"codigo":"package main"}`})
	r, err := clienteDe(t, cfgRoteado(url)).PerguntarRota(context.Background(), "forjar", "forjar", "s", "p", "")
	if err != nil {
		t.Fatal(err)
	}
	if r.ModeloNome != "pesado" || p.n("m-rapido") != 0 {
		t.Errorf("forjar é rota fixa: tinha de ir só ao pesado (foi %q, classificador chamado %d vez)", r.ModeloNome, p.n("m-rapido"))
	}
	if strings.Contains(p.sistema["m-pesado"], "ROTEAMENTO") {
		t.Error("o pesado não recebe o bloco de classificação")
	}
}

func TestClassificadorConfianteResponde(t *testing.T) {
	p, url := novaPonta(t, map[string]string{
		"m-rapido": `{"decisoes":[],"confianca":0.95,"escalar":false}`, "m-pesado": `{}`,
	})
	r, err := clienteDe(t, cfgRoteado(url)).PerguntarRota(context.Background(), "g1-despacho", "auditar", "s", "p", "")
	if err != nil {
		t.Fatal(err)
	}
	if r.ModeloNome != "rapido" || r.Escalado || p.n("m-pesado") != 0 {
		t.Errorf("classificador confiante não escala: %+v (pesado chamado %d)", r, p.n("m-pesado"))
	}
	if !strings.Contains(p.sistema["m-rapido"], "ROTEAMENTO") {
		t.Error("o classificador tem de receber o pedido de confianca/escalar")
	}
}

func TestClassificadorEscala(t *testing.T) {
	casos := map[string]string{
		"pediu":           `{"decisoes":[],"confianca":0.9,"escalar":true}`,
		"confiança baixa": `{"decisoes":[],"confianca":0.4,"escalar":false}`,
		"sem confiança":   `{"decisoes":[]}`,
		"não é JSON":      `acho que é seguro`,
	}
	for nome, resp := range casos {
		p, url := novaPonta(t, map[string]string{"m-rapido": resp, "m-pesado": `{"decisoes":[{"verbo":"vetar"}]}`})
		r, err := clienteDe(t, cfgRoteado(url)).PerguntarRota(context.Background(), "g3-fato", "auditar", "s", "p", "low")
		if err != nil {
			t.Fatalf("%s: %v", nome, err)
		}
		if !r.Escalado || r.ModeloNome != "pesado" || !strings.Contains(r.Texto, "vetar") {
			t.Errorf("%s: tinha de escalar e valer a resposta do pesado: %+v", nome, r)
		}
		if r.MotivoRota == "" || p.n("m-rapido") != 1 {
			t.Errorf("%s: a escalada precisa dizer o motivo: %q", nome, r.MotivoRota)
		}
	}
}

func TestSeveridadeAltaPulaOClassificador(t *testing.T) {
	p, url := novaPonta(t, map[string]string{"m-rapido": `{}`, "m-pesado": `{"ok":true}`})
	payload := `{"fatos":[{"kind":"finding","sev":"low"},{"kind":"finding","sev":"crit"}]}`
	r, err := clienteDe(t, cfgRoteado(url)).PerguntarRota(context.Background(), "g3-fato", "auditar", "s", "p", sevMaxima(payload))
	if err != nil {
		t.Fatal(err)
	}
	if r.ModeloNome != "pesado" || p.n("m-rapido") != 0 || !strings.Contains(r.MotivoRota, "crit") {
		t.Errorf("fato crit vai ao pesado por decisão do código: %+v (rápido chamado %d)", r, p.n("m-rapido"))
	}
}

func TestQuedaParaOProximoModelo(t *testing.T) {
	p, url := novaPonta(t, map[string]string{"m-pesado": `{"decisoes":[]}`})
	r, err := clienteDe(t, cfgRoteado(url)).PerguntarRota(context.Background(), "g1-despacho", "auditar", "s", "p", "")
	if err != nil {
		t.Fatal(err)
	}
	if r.ModeloNome != "pesado" || len(r.Queda) != 1 || !strings.HasPrefix(r.Queda[0], "rapido:") {
		t.Errorf("queda mal registrada: %+v", r)
	}
	_ = p
}

func TestTodosForaDoArFalhaComALista(t *testing.T) {
	_, url := novaPonta(t, map[string]string{})
	_, err := clienteDe(t, cfgRoteado(url)).PerguntarRota(context.Background(), "validar", "validar", "s", "p", "")
	if err == nil || !strings.Contains(err.Error(), "rapido") || !strings.Contains(err.Error(), "local") {
		t.Errorf("a falha total tem de listar cada modelo que caiu: %v", err)
	}
}

func TestPesadoForaDoArFicaComOClassificador(t *testing.T) {
	_, url := novaPonta(t, map[string]string{"m-rapido": `{"decisoes":[],"escalar":true}`})
	r, err := clienteDe(t, cfgRoteado(url)).PerguntarRota(context.Background(), "g1-despacho", "auditar", "s", "p", "")
	if err != nil {
		t.Fatal(err)
	}
	if r.ModeloNome != "rapido" || r.Escalado || !strings.Contains(r.MotivoRota, "pesado falhou") {
		t.Errorf("sem o pesado, vale o classificador, dizendo que quis subir: %+v", r)
	}
}

func TestSemRoteamentoNadaMuda(t *testing.T) {
	p, url := novaPonta(t, map[string]string{"local": `{"ok":true}`})
	c := cfgRoteado(url)
	c.Modelos, c.Roteamento = nil, nil
	c.Backend = "openai"
	r, err := clienteDe(t, c).Perguntar(context.Background(), "validar", "s", "p")
	if err != nil {
		t.Fatal(err)
	}
	if r.ModeloNome != "" || r.Escalado || p.n("local") != 1 {
		t.Errorf("sem roteamento, vai ao backend ativo como antes: %+v", r)
	}
	if strings.Contains(p.sistema["local"], "ROTEAMENTO") {
		t.Error("sem roteamento não há bloco de classificação")
	}
}

func TestConfigDeRoteamentoRecusaReferenciaQuebrada(t *testing.T) {
	casos := map[string]func(*Config){
		"modelos.x":              func(c *Config) { c.Modelos["x"] = Modelo{Backend: "nao-existe"} },
		"roteamento.pesado":      func(c *Config) { c.Roteamento.Pesado = "fantasma" },
		"roteamento.fixo.forjar": func(c *Config) { c.Roteamento.Fixo["forjar"] = "fantasma" },
		"queda[1]":               func(c *Config) { c.Roteamento.Queda = []string{"rapido", "fantasma"} },
		"sev_minima":             func(c *Config) { c.Roteamento.EscalarSe.SevMinima = "alta" },
	}
	for campo, estragar := range casos {
		c := cfgRoteado("http://x")
		estragar(c)
		err := c.Valida()
		if err == nil || !strings.Contains(err.Error(), campo) {
			t.Errorf("%s: o erro tem de dizer qual campo: %v", campo, err)
		}
	}
}

func TestConfigComRoteamentoLidoDoArquivo(t *testing.T) {
	dir := t.TempDir()
	arq := dir + "/analista.json"
	conteudo := `{"modelos":{"rapido":{"backend":"hermes","modelo":"claude-haiku-5-5"},
		"pesado":{"backend":"hermes","modelo":"claude-mythos-5-1"}},
		"roteamento":{"classificador":"rapido","pesado":"pesado","fixo":{"relatorio":"pesado"},
		"escalar_se":{"confianca_abaixo":0.7,"sev_minima":"high"}}}`
	if err := os.WriteFile(arq, []byte(conteudo), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := CarregarConfig(arq, true)
	if err != nil {
		t.Fatalf("config com modelos e roteamento recusado: %v", err)
	}
	if !c.roteado() || c.Roteamento.Fixo["relatorio"] != "pesado" {
		t.Errorf("roteamento não carregou: %+v", c.Roteamento)
	}
}

func TestAuditoriaGravaQuemDecidiu(t *testing.T) {
	_, url := novaPonta(t, map[string]string{
		"m-rapido": `{"decisoes":[{"verbo":"vetar","porque":"duplicata","alvo":"x"}],"confianca":0.3}`,
		"m-pesado": `{"decisoes":[{"verbo":"vetar","porque":"duplicata confirmada","alvo":"x"}]}`,
	})
	c := cfgRoteado(url)
	a, err := NovoAnalista(c, NovosTrilhos(c, t.TempDir(), nil), nil, NovaSaida(false))
	if err != nil {
		t.Fatal(err)
	}
	au, err := a.Auditar(context.Background(), "g1-despacho", `{"acoes":[]}`)
	if err != nil {
		t.Fatal(err)
	}
	if len(au.Decisoes) != 1 {
		t.Fatalf("decisões: %+v", au.Decisoes)
	}
	d := au.Decisoes[0]
	if d.Modelo != "pesado" || !d.Escalado || d.MotivoRota == "" {
		t.Errorf("a decisão tem de dizer que o pesado respondeu depois de escalar: %+v", d)
	}
}

func TestMedirPassaPelosTrilhos(t *testing.T) {
	_, url := novaPonta(t, map[string]string{
		"m-pesado": `{"decisoes":[
			{"verbo":"medir","porque":"a chave abre?","chave":"k","ferramenta":"curl","argv":["http://x"]},
			{"verbo":"medir","porque":"a chave abre?","chave":"k","ferramenta":"portscan","argv":["-p","80","127.0.0.1"]}]}`,
	})
	c := cfgRoteado(url)
	c.Roteamento.Fixo["g3-fato"] = "pesado"
	dir := t.TempDir()
	if err := os.MkdirAll(dir+"/portscan", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/portscan/portscan", []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	a, err := NovoAnalista(c, NovosTrilhos(c, dir, nil), nil, NovaSaida(false))
	if err != nil {
		t.Fatal(err)
	}
	au, err := a.Auditar(context.Background(), "g3-fato", `{"fatos":[]}`)
	if err != nil {
		t.Fatal(err)
	}
	if len(au.Decisoes) != 1 || au.Decisoes[0].Ferramenta != "portscan" {
		t.Errorf("curl não é do arsenal e tem de cair nos trilhos; o portscan passa: %+v", au.Decisoes)
	}
}
