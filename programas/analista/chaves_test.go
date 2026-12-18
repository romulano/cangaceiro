package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func configComPool(t *testing.T, url string, vars ...string) *Config {
	t.Helper()
	dir := t.TempDir()
	c := ConfigPadrao()
	c.Arquivo = filepath.Join(dir, "analista.json")
	c.Backend = "pool"
	c.Backends["pool"] = Backend{
		Tipo:    "http",
		URL:     url,
		Metodo:  "POST",
		Headers: map[string]string{"Content-Type": "application/json", "Authorization": "Bearer {{chave}}"},
		Corpo: map[string]any{
			"model":    "x",
			"messages": []any{map[string]any{"role": "user", "content": "{{prompt}}"}},
		},
		Resposta:  RespostaMapa{Texto: "texto"},
		Timeout:   "5s",
		ChavesEnv: vars,
	}
	if err := c.Valida(); err != nil {
		t.Fatalf("config de teste inválido: %v", err)
	}
	return c
}

func TestConfigRecusaAsDuasMetadesSoltasDoRodizio(t *testing.T) {
	semMarca := Backend{
		Tipo: "http", URL: "http://x", Corpo: map[string]any{"p": "{{prompt}}"},
		Headers:  map[string]string{"Authorization": "Bearer {{env:K}}"},
		Resposta: RespostaMapa{Texto: "t"}, ChavesEnv: []string{"{{env:K}}"},
	}
	err := validarChaves("meu", semMarca)
	if err == nil || !strings.Contains(err.Error(), "inerte") {
		t.Errorf("pool sem {{chave}} tinha de ser recusado: %v", err)
	}

	marcaSemPool := Backend{
		Tipo: "http", URL: "http://x", Corpo: map[string]any{"p": "{{prompt}}"},
		Headers:  map[string]string{"Authorization": "Bearer {{chave}}"},
		Resposta: RespostaMapa{Texto: "t"},
	}
	err = validarChaves("meu", marcaSemPool)
	if err == nil || !strings.Contains(err.Error(), "sem credencial") {
		t.Errorf("{{chave}} sem pool tinha de ser recusado: %v", err)
	}

	bom := marcaSemPool
	bom.ChavesEnv = []string{"{{env:K}}"}
	if err := validarChaves("meu", bom); err != nil {
		t.Errorf("o par completo foi recusado: %v", err)
	}
	vazio := bom
	vazio.ChavesEnv = []string{"  "}
	if err := validarChaves("meu", vazio); err == nil {
		t.Error("chaves_env com entrada vazia tinha de ser recusado")
	}
}

func TestRotacaoUsaAChaveSeguinteNaMesmaChamada(t *testing.T) {
	var mu sync.Mutex
	var vistas []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		chave := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		vistas = append(vistas, chave)
		mu.Unlock()
		if chave == "morta" {
			w.WriteHeader(429)
			_, _ = w.Write([]byte(`{"error":{"message":"insufficient_quota"}}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"texto": "respondi"})
	}))
	defer srv.Close()

	t.Setenv("K_MORTA", "morta")
	t.Setenv("K_VIVA", "viva")
	cfg := configComPool(t, srv.URL, "{{env:K_MORTA}}", "{{env:K_VIVA}}")
	cli, err := NovoCliente(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var avisos []string
	cli.ComAviso(func(m string) { avisos = append(avisos, m) })

	res, err := cli.Perguntar(context.Background(), "escolher", "sis", "prompt")
	if err != nil {
		t.Fatalf("a chamada falhou com uma chave viva no pool: %v", err)
	}
	if res.Texto != "respondi" {
		t.Errorf("texto %q", res.Texto)
	}
	if len(vistas) != 2 || vistas[0] != "morta" || vistas[1] != "viva" {
		t.Fatalf("ordem de tentativa errada: %v", vistas)
	}
	if len(avisos) != 1 || !strings.Contains(avisos[0], "K_MORTA") || !strings.Contains(avisos[0], "cota") {
		t.Errorf("o aviso não nomeia a variável e o motivo: %v", avisos)
	}
	for _, a := range avisos {
		if strings.Contains(a, "morta") && !strings.Contains(a, "K_MORTA") {
			t.Errorf("o aviso vazou o valor da chave: %q", a)
		}
	}
}

func TestEsperaSobreviveAoProcesso(t *testing.T) {
	var mu sync.Mutex
	var vistas []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chave := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		mu.Lock()
		vistas = append(vistas, chave)
		mu.Unlock()
		if chave == "morta" {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":{"message":"invalid_api_key"}}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"texto": "ok"})
	}))
	defer srv.Close()

	t.Setenv("K_MORTA", "morta")
	t.Setenv("K_VIVA", "viva")
	cfg := configComPool(t, srv.URL, "{{env:K_MORTA}}", "{{env:K_VIVA}}")

	cli1, _ := NovoCliente(cfg)
	if _, err := cli1.Perguntar(context.Background(), "escolher", "s", "p"); err != nil {
		t.Fatal(err)
	}
	estado := filepath.Join(filepath.Dir(cfg.Arquivo), ".analista-chaves.json")
	b, err := os.ReadFile(estado)
	if err != nil {
		t.Fatalf("a espera não foi gravada: %v", err)
	}
	if strings.Contains(string(b), `"morta"`) {
		t.Errorf("o estado gravou o VALOR da chave: %s", b)
	}
	if !strings.Contains(string(b), "K_MORTA") || !strings.Contains(string(b), motivoCredencial) {
		t.Errorf("o estado não diz qual variável e por quê: %s", b)
	}
	st, _ := os.Stat(estado)
	if m := st.Mode().Perm(); m != 0o600 {
		t.Errorf("o estado saiu %v, esperava 0600", m)
	}

	mu.Lock()
	vistas = nil
	mu.Unlock()
	cli2, _ := NovoCliente(cfg)
	if _, err := cli2.Perguntar(context.Background(), "escolher", "s", "p"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(vistas) != 1 || vistas[0] != "viva" {
		t.Fatalf("a consulta seguinte gastou uma chamada na chave esgotada: %v", vistas)
	}
}

func TestChaveEmEsperaAindaETentadaPorUltimo(t *testing.T) {
	t.Setenv("K_A", "a")
	t.Setenv("K_B", "b")
	cfg := configComPool(t, "http://127.0.0.1:1", "{{env:K_A}}", "{{env:K_B}}")
	b := cfg.Backends["pool"]
	pool := NovoPool(cfg, b)
	if pool == nil || pool.Len() != 2 {
		t.Fatal("pool não montou")
	}
	pool.Recusar(0, motivoCota, "429")
	pool.Recusar(1, motivoCredencial, "401")
	ordem := pool.Ordem()
	if len(ordem) != 2 {
		t.Fatalf("com todas em espera, a ordem devolveu %d chaves — a IA pararia de responder", len(ordem))
	}
	if ordem[0] != 0 {
		t.Errorf("a de espera mais curta não veio primeiro: %v", ordem)
	}

	pool.Liberar(0)
	if o := pool.Ordem(); o[0] != 0 {
		t.Errorf("a chave liberada não voltou à frente: %v", o)
	}
}

func TestErroDeServidorNaoQueimaOPool(t *testing.T) {
	var n int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		mu.Unlock()
		w.WriteHeader(500)
		_, _ = w.Write([]byte(`{"error":{"message":"internal"}}`))
	}))
	defer srv.Close()

	t.Setenv("K_A", "a")
	t.Setenv("K_B", "b")
	cfg := configComPool(t, srv.URL, "{{env:K_A}}", "{{env:K_B}}")
	cfg.Limites.Tentativas = 1
	cli, _ := NovoCliente(cfg)
	if _, err := cli.Perguntar(context.Background(), "escolher", "s", "p"); err == nil {
		t.Fatal("esperava erro")
	}
	mu.Lock()
	defer mu.Unlock()
	if n != 1 {
		t.Errorf("o 500 foi tratado como recusa de chave: %d chamadas", n)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(cfg.Arquivo), ".analista-chaves.json")); err == nil {
		t.Error("um 500 pôs chave em espera")
	}
}

func TestVariavelVaziaNaoEntraNoPool(t *testing.T) {
	t.Setenv("K_CHEIA", "tem")
	t.Setenv("K_VAZIA", "")
	cfg := configComPool(t, "http://127.0.0.1:1", "{{env:K_VAZIA}}", "{{env:K_CHEIA}}")
	pool := NovoPool(cfg, cfg.Backends["pool"])
	if pool == nil || pool.Len() != 1 {
		t.Fatalf("pool com %v entradas", pool)
	}
	if pool.Nome(0) != "K_CHEIA" {
		t.Errorf("sobrou a variável errada: %s", pool.Nome(0))
	}
}

func TestSemPoolNadaMuda(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer do-ambiente" {
			t.Errorf("header veio %q", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{"content": "ok"}}},
		})
	}))
	defer srv.Close()
	t.Setenv("IA_API_KEY", "do-ambiente")
	cfg := ConfigPadrao()
	cfg.Backend = "openai"
	b := cfg.Backends["openai"]
	b.URL = srv.URL
	cfg.Backends["openai"] = b
	if err := cfg.Valida(); err != nil {
		t.Fatal(err)
	}
	cli, _ := NovoCliente(cfg)
	if _, err := cli.Perguntar(context.Background(), "escolher", "s", "p"); err != nil {
		t.Fatalf("o caminho sem pool quebrou: %v", err)
	}
}

func TestMotivoDaRecusaClassifica(t *testing.T) {
	casos := []struct {
		status        int
		corpo, espera string
	}{
		{401, "", motivoCredencial},
		{403, "", motivoCredencial},
		{429, "", motivoCota},
		{402, "", motivoCota},
		{400, `{"error":{"code":"insufficient_quota"}}`, motivoCota},
		{400, `{"error":{"message":"Your credit balance is too low"}}`, motivoCota},
		{400, `{"error":{"code":"invalid_api_key"}}`, motivoCredencial},
		{500, "internal", ""},
		{400, `{"error":"model does not support temperature"}`, ""},
		{400, `{"error":"max_tokens above limit"}`, ""},
	}
	for _, c := range casos {
		if got := motivoDaRecusa(c.status, c.corpo); got != c.espera {
			t.Errorf("HTTP %d %q: veio %q, esperava %q", c.status, c.corpo, got, c.espera)
		}
	}
}

func TestEsperaDeUsaPadraoQuandoMalConfigurada(t *testing.T) {
	c := ChavesCfg{EsperaCota: "banana", EsperaCredencial: ""}
	if d := c.esperaDe(motivoCota); d != esperaCotaPadrao {
		t.Errorf("espera_cota inválida devia cair no padrão, veio %v", d)
	}
	if d := c.esperaDe(motivoCredencial); d != esperaCredencialPadrao {
		t.Errorf("espera_credencial vazia devia cair no padrão, veio %v", d)
	}
	c2 := ChavesCfg{EsperaCota: "90s"}
	if d := c2.esperaDe(motivoCota); d != 90*time.Second {
		t.Errorf("espera_cota configurada não valeu: %v", d)
	}
}
