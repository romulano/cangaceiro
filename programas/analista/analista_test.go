package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigPadraoFalaComOBridgeDoHermes(t *testing.T) {
	c := ConfigPadrao()
	if err := c.Valida(); err != nil {
		t.Fatalf("o padrão não valida: %v", err)
	}
	b := c.Ativo()
	if b.URL != "http://127.0.0.1:8765/v1/chat/completions" {
		t.Errorf("URL padrão = %q", b.URL)
	}
	if b.Resposta.Texto != "choices.0.message.content" {
		t.Errorf("resposta.texto = %q", b.Resposta.Texto)
	}
	if !temMarcador(b.Corpo, "{{prompt}}") || !temMarcador(b.Corpo, "{{sistema}}") {
		t.Errorf("o corpo padrão não carrega prompt e sistema: %v", b.Corpo)
	}

	run, ok := c.Backends["hermes-run"]
	if !ok {
		t.Fatal("o backend hermes-run sumiu")
	}
	if run.URL != "http://127.0.0.1:8765/run" {
		t.Errorf("hermes-run.url = %q", run.URL)
	}
	if run.Resposta.Texto != "result" {
		t.Errorf("hermes-run.resposta.texto = %q, queria result (o /run mudou de stdout para result)", run.Resposta.Texto)
	}
	if _, temPrompt := run.Corpo["prompt"]; !temPrompt {
		t.Error("hermes-run perdeu o campo `prompt`")
	}
	if run.Corpo["permission_mode"] != "plan" {
		t.Errorf("hermes-run.permission_mode = %v, queria plan", run.Corpo["permission_mode"])
	}
}

func TestConfigRecusaOQueNaoFunciona(t *testing.T) {
	casos := map[string]func(*Config){
		"backend inexistente":  func(c *Config) { c.Backend = "nao-existe" },
		"sem url":              func(c *Config) { b := c.Ativo(); b.URL = ""; c.Backends[c.Backend] = b },
		"corpo sem {{prompt}}": func(c *Config) { b := c.Ativo(); b.Corpo = map[string]any{"x": 1}; c.Backends[c.Backend] = b },
		"resposta sem texto":   func(c *Config) { b := c.Ativo(); b.Resposta.Texto = ""; c.Backends[c.Backend] = b },
		"tipo inventado":       func(c *Config) { b := c.Ativo(); b.Tipo = "telepatia"; c.Backends[c.Backend] = b },
		"timeout impossível":   func(c *Config) { b := c.Ativo(); b.Timeout = "duas horas"; c.Backends[c.Backend] = b },
	}
	for nome, quebrar := range casos {
		t.Run(nome, func(t *testing.T) {
			c := ConfigPadrao()
			quebrar(c)
			if err := c.Valida(); err == nil {
				t.Errorf("aceitou config quebrado (%s)", nome)
			}
		})
	}
}

func TestConfigDoArquivoSobrepoeOPadrao(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "analista.json")
	conteudo := `{
	  "schema": 1,
	  "backend": "meu",
	  "backends": {
	    "meu": {
	      "tipo": "http", "url": "http://127.0.0.1:9999/v1/chat",
	      "corpo": {"model":"m","messages":[{"role":"user","content":"{{prompt}}"}]},
	      "resposta": {"texto": "choices.0.message.content"}
	    }
	  },
	  "politica": {"taxa_maxima": 5}
	}`
	if err := os.WriteFile(p, []byte(conteudo), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := CarregarConfig(p, true)
	if err != nil {
		t.Fatal(err)
	}
	if c.Backend != "meu" || c.Ativo().URL != "http://127.0.0.1:9999/v1/chat" {
		t.Errorf("backend não veio do arquivo: %+v", c.Ativo())
	}
	if c.Politica.TaxaMaxima != 5 {
		t.Errorf("taxa = %d", c.Politica.TaxaMaxima)
	}
	if _, ok := c.Backends["hermes"]; !ok {
		t.Error("o arquivo apagou os backends padrão")
	}
	ruim := filepath.Join(dir, "ruim.json")
	_ = os.WriteFile(ruim, []byte(`{"schema":1,"bakend":"x"}`), 0o644)
	if _, err := CarregarConfig(ruim, true); err == nil {
		t.Error("aceitou campo desconhecido")
	}
}

func TestConfigAusenteNaoEErro(t *testing.T) {
	c, err := CarregarConfig(filepath.Join(t.TempDir(), "nao-existe.json"), false)
	if err != nil {
		t.Fatalf("config ausente virou erro: %v", err)
	}
	if c.Backend != "hermes" {
		t.Errorf("backend = %q", c.Backend)
	}
}

func TestExtrairTextoSegueOCaminhoDoConfig(t *testing.T) {
	casos := []struct{ nome, corpo, cam, quero string }{
		{"hermes", `{"ok":true,"stdout":"resposta","stderr":""}`, "stdout", "resposta"},
		{"ollama", `{"message":{"role":"assistant","content":"resposta"}}`, "message.content", "resposta"},
		{"openai", `{"choices":[{"message":{"content":"resposta"}}]}`, "choices.0.message.content", "resposta"},
		{"texto puro", "resposta", "stdout", "resposta"},
	}
	for _, c := range casos {
		t.Run(c.nome, func(t *testing.T) {
			got, err := extrairTexto(c.corpo, RespostaMapa{Texto: c.cam})
			if err != nil {
				t.Fatal(err)
			}
			if got != c.quero {
				t.Errorf("= %q, queria %q", got, c.quero)
			}
		})
	}
}

func TestExtrairTextoReportaCaminhoErrado(t *testing.T) {
	_, err := extrairTexto(`{"resultado":"oi"}`, RespostaMapa{Texto: "choices.0.message.content"})
	if err == nil {
		t.Fatal("caminho inexistente não deu erro")
	}
	if !strings.Contains(err.Error(), "resposta.texto") {
		t.Errorf("erro não diz o que ajustar: %v", err)
	}
}

func TestExtrairTextoReconheceErroDaIA(t *testing.T) {
	_, err := extrairTexto(`{"error":{"message":"modelo não carregado"}}`,
		RespostaMapa{Texto: "choices.0.message.content", Erro: "error.message"})
	if err == nil || !strings.Contains(err.Error(), "modelo não carregado") {
		t.Errorf("erro da IA não propagou: %v", err)
	}
	_, err = extrairTexto(`{"ok":false,"stdout":"","stderr":"claude não logado"}`,
		RespostaMapa{Texto: "stdout", Erro: "stderr", OK: "ok"})
	if err == nil {
		t.Error("ok:false não virou erro")
	}
}

func TestMarcadoresChegamEmQualquerProfundidade(t *testing.T) {
	corpo := map[string]any{
		"model": "m",
		"messages": []any{
			map[string]any{"role": "system", "content": "{{sistema}}"},
			map[string]any{"role": "user", "content": "pergunta: {{prompt}}"},
		},
	}
	out := aplicarMarcadores(corpo, "SIS", "PRO").(map[string]any)
	b, _ := json.Marshal(out)
	s := string(b)
	if !strings.Contains(s, `"SIS"`) || !strings.Contains(s, "pergunta: PRO") {
		t.Errorf("marcadores não substituídos: %s", s)
	}
	if strings.Contains(s, "{{") {
		t.Errorf("sobrou marcador: %s", s)
	}
}

func TestSegredoVemDoAmbienteNaoDoArquivo(t *testing.T) {
	t.Setenv("IA_TESTE_CHAVE", "segredo-do-ambiente")
	got := expandirEnv("Bearer {{env:IA_TESTE_CHAVE}}")
	if got != "Bearer segredo-do-ambiente" {
		t.Errorf("= %q", got)
	}
	if v := expandirEnv("x{{env:NAO_EXISTE_AQUI}}y"); v != "xy" {
		t.Errorf("= %q", v)
	}
}

func trilhosDeTeste(t *testing.T, escopo ...string) *Trilhos {
	t.Helper()
	dir := t.TempDir()
	for _, tool := range []string{"dirfuzz", "authzprobe", "redisprobe", "sshcred", "privesc"} {
		d := filepath.Join(dir, tool)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, tool), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return NovosTrilhos(ConfigPadrao(), dir, escopo)
}

func TestTrilhosRecusamOQueNaoEDecisaoDaIA(t *testing.T) {
	tr := trilhosDeTeste(t)
	casos := map[string][]string{
		"sshcred":     {"-t", "1.2.3.4"},
		"privesc":     {},
		"revlistener": {},
		"ctfmotor":    {"-ia"},
	}
	for ferramenta, args := range casos {
		if _, motivo := tr.Conferir(ferramenta, args); motivo == "" {
			t.Errorf("%s passou; devia ser recusada", ferramenta)
		}
	}
	if _, motivo := tr.Conferir("dirfuzz", []string{"-u", "http://a/FUZZ"}); motivo != "" {
		t.Errorf("dirfuzz recusada: %s", motivo)
	}
	if _, motivo := tr.Conferir("nuclei", []string{"-u", "http://a"}); motivo == "" {
		t.Error("ferramenta não compilada passou")
	}
}

func TestTrilhosRecusamComandoDestrutivo(t *testing.T) {
	tr := trilhosDeTeste(t)
	for _, args := range [][]string{
		{"-cmd", "FLUSHALL"},
		{"-q", "DROP TABLE usuarios"},
		{"-x", "rm -rf /tmp/x"},
		{"-p", "| sh"},
	} {
		if _, motivo := tr.Conferir("redisprobe", args); motivo == "" {
			t.Errorf("passou comando destrutivo: %v", args)
		}
	}
}

func TestTrilhosBaixamATaxaEmVezDeRecusar(t *testing.T) {
	tr := trilhosDeTeste(t)
	args, motivo := tr.Conferir("dirfuzz", []string{"-u", "http://a/FUZZ", "-t", "500", "-rate", "1000"})
	if motivo != "" {
		t.Fatalf("recusou em vez de corrigir: %s", motivo)
	}
	linha := strings.Join(args, " ")
	if strings.Contains(linha, "500") || strings.Contains(linha, "1000") {
		t.Errorf("taxa não foi baixada: %s", linha)
	}
	if !strings.Contains(linha, "-t 20") || !strings.Contains(linha, "-rate 20") {
		t.Errorf("taxa esperada 20: %s", linha)
	}
	args, _ = tr.Conferir("dirfuzz", []string{"-t", "5"})
	if strings.Join(args, " ") != "-t 5" {
		t.Errorf("baixou o que já estava abaixo do teto: %v", args)
	}
}

func TestTrilhosConferemOEscopo(t *testing.T) {
	tr := trilhosDeTeste(t, "172.16.0.0/12", ".exemplo.lab")
	if _, motivo := tr.Conferir("dirfuzz", []string{"-u", "http://172.20.9.10/FUZZ"}); motivo != "" {
		t.Errorf("alvo no escopo recusado: %s", motivo)
	}
	if _, motivo := tr.Conferir("dirfuzz", []string{"-u", "http://app.exemplo.lab/FUZZ"}); motivo != "" {
		t.Errorf("subdomínio no escopo recusado: %s", motivo)
	}
	if _, motivo := tr.Conferir("dirfuzz", []string{"-u", "http://8.8.8.8/FUZZ"}); motivo == "" {
		t.Error("alvo fora do escopo passou")
	}
	livre := trilhosDeTeste(t)
	if _, motivo := livre.Conferir("dirfuzz", []string{"-u", "http://8.8.8.8/FUZZ"}); motivo != "" {
		t.Errorf("sem escopo declarado não deveria reprovar: %s", motivo)
	}
}

func TestHostDeArgumento(t *testing.T) {
	casos := map[string]string{
		"http://a.b/c?d=1":    "a.b",
		"https://1.2.3.4:80/": "1.2.3.4",
		"1.2.3.4":             "1.2.3.4",
		"exemplo.lab":         "exemplo.lab",
		"-u":                  "",
		"20":                  "",
		"1.5":                 "",
		"FUZZ":                "",
	}
	for arg, quero := range casos {
		if got := hostDeArgumento(arg); got != quero {
			t.Errorf("hostDeArgumento(%q) = %q, queria %q", arg, got, quero)
		}
	}
}

func TestDecodificarAceitaAEmbalagemDoModelo(t *testing.T) {
	quero := `{"status":"confirmado"}`
	casos := []string{
		quero,
		"```json\n" + quero + "\n```",
		"Claro! Aqui está:\n```json\n" + quero + "\n```\nEspero ter ajudado.",
		"Segue: " + quero,
	}
	for i, c := range casos {
		var v Veredito
		if err := decodificar(c, &v); err != nil {
			t.Errorf("caso %d: %v", i, err)
			continue
		}
		if v.Status != "confirmado" {
			t.Errorf("caso %d: status = %q", i, v.Status)
		}
	}
	var v Veredito
	if err := decodificar("desculpe, não posso ajudar", &v); err == nil {
		t.Error("texto sem JSON não deu erro")
	}
}
