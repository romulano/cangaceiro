package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func pontaHermes(t *testing.T, pendentes int32) (*httptest.Server, *int32) {
	t.Helper()
	var consultas int32
	mux := http.NewServeMux()
	ticket := map[string]any{
		"id": "job-42", "object": "hermes.job", "status": "executando",
		"consultar_em": "/jobs/job-42",
	}
	mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(ticket)
	})
	mux.HandleFunc("/jobs/job-42", func(w http.ResponseWriter, _ *http.Request) {
		if atomic.AddInt32(&consultas, 1) <= pendentes {
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(ticket)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{
				"message": map[string]any{"role": "assistant", "content": "o código forjado"},
			}},
		})
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s, &consultas
}

func cfgComAgendamento(url string, intervalo string) *Config {
	c := ConfigPadrao()
	b := c.Backends["hermes"]
	b.URL = url + "/v1/chat/completions"
	b.Agendamento = &Agendamento{
		CampoEstado: "status", ValorPendente: "executando",
		CampoID: "id", URL: url + "/jobs/{{id}}", Intervalo: intervalo,
	}
	c.Backends["hermes"] = b
	c.Limites.Tentativas = 1
	return c
}

func TestTicketEsperaOTrabalhoEmVezDeMorrerNoPrazo(t *testing.T) {
	s, consultas := pontaHermes(t, 2)
	cli, err := NovoCliente(cfgComAgendamento(s.URL, "10ms"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := cli.Perguntar(context.Background(), "forjar", "sistema", "forje")
	if err != nil {
		t.Fatalf("o ticket não foi seguido até o fim: %v", err)
	}
	if r.Texto != "o código forjado" {
		t.Errorf("texto = %q", r.Texto)
	}
	if n := atomic.LoadInt32(consultas); n != 3 {
		t.Errorf("consultas = %d, esperado 3 (duas pendentes + a que trouxe a resposta)", n)
	}
}

func TestTicketRespeitaOPrazoDeQuemChamou(t *testing.T) {
	s, _ := pontaHermes(t, 1<<30)
	cli, err := NovoCliente(cfgComAgendamento(s.URL, "10ms"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	t0 := time.Now()
	_, err = cli.Perguntar(ctx, "forjar", "sistema", "forje")
	if err == nil {
		t.Fatal("um trabalho que nunca termina tem de falhar quando o prazo acaba")
	}
	if d := time.Since(t0); d > 3*time.Second {
		t.Errorf("demorou %v: o laço não olhou para o ctx", d)
	}
	for _, quero := range []string{"job-42", "consulta"} {
		if !strings.Contains(err.Error(), quero) {
			t.Errorf("o erro não diz %q: %v", quero, err)
		}
	}
}

func TestSemAgendamentoNaoHaConsulta(t *testing.T) {
	var chamadas int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&chamadas, 1)
		fmt.Fprint(w, `{"choices":[{"message":{"content":"direto"}}]}`)
	}))
	defer s.Close()

	c := cfgComAgendamento(s.URL, "10ms")
	b := c.Backends["hermes"]
	b.URL, b.Agendamento = s.URL, nil
	c.Backends["hermes"] = b

	cli, err := NovoCliente(c)
	if err != nil {
		t.Fatal(err)
	}
	r, err := cli.Perguntar(context.Background(), "forjar", "sistema", "forje")
	if err != nil {
		t.Fatal(err)
	}
	if r.Texto != "direto" || atomic.LoadInt32(&chamadas) != 1 {
		t.Errorf("texto=%q chamadas=%d", r.Texto, atomic.LoadInt32(&chamadas))
	}
}

func TestTicketSemIDFalhaDizendoOQueFaltou(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprint(w, `{"status":"executando"}`)
	}))
	defer s.Close()

	c := cfgComAgendamento(s.URL, "10ms")
	b := c.Backends["hermes"]
	b.URL = s.URL
	c.Backends["hermes"] = b
	cli, err := NovoCliente(c)
	if err != nil {
		t.Fatal(err)
	}
	_, err = cli.Perguntar(context.Background(), "forjar", "sistema", "forje")
	if err == nil || !strings.Contains(err.Error(), `"id"`) {
		t.Fatalf("erro devia apontar o campo que faltou: %v", err)
	}
}

func TestSoAsTarefasLongasAgendamPorPadrao(t *testing.T) {
	c := ConfigPadrao()
	for _, nome := range []string{"forjar", "relatorio"} {
		corpo := map[string]any{}
		aplicarTarefa(corpo, c.Tarefas[nome])
		if corpo["agendar"] != true {
			t.Errorf("tarefa %q tem de pedir agendamento por padrão", nome)
		}
		if n, ok := numeroDe(corpo["job_seconds"]); !ok || n <= 0 {
			t.Errorf("tarefa %q agenda sem piso de prazo: job_seconds=%v", nome, corpo["job_seconds"])
		}
	}
	for _, nome := range []string{"validar", "auditar", "escolher", "propor"} {
		outro := map[string]any{}
		aplicarTarefa(outro, c.Tarefas[nome])
		if _, tem := outro["agendar"]; tem {
			t.Errorf("tarefa de laço %q não devia agendar: gate lento é problema a resolver, não trabalho a adiar", nome)
		}
	}
}

func TestPrazoDoJobEncurtaParaOPrazoDeQuemChamou(t *testing.T) {
	c := ConfigPadrao()
	b := c.Backends["hermes"]

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	corpo := map[string]any{}
	aplicarTarefa(corpo, c.Tarefas["forjar"])
	if n, _ := numeroDe(corpo["job_seconds"]); n != 1800 {
		t.Fatalf("o piso do config mudou (%d); o teste perdeu o sentido", n)
	}
	ajustarPrazoDoJob(ctx, corpo, b)
	n, _ := numeroDe(corpo["job_seconds"])
	if n > 8*60 || n < 8*60-5 {
		t.Errorf("job_seconds = %d, esperado ~480 (o prazo que sobrou), não os 1800 do config", n)
	}
}

func TestPrazoDoJobNaoEstica(t *testing.T) {
	c := ConfigPadrao()
	b := c.Backends["hermes"]
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()

	corpo := map[string]any{"agendar": true, "job_seconds": 120}
	ajustarPrazoDoJob(ctx, corpo, b)
	if n, _ := numeroDe(corpo["job_seconds"]); n != 120 {
		t.Errorf("job_seconds = %d: um prazo folgado não pode afrouxar o que foi configurado", n)
	}
}

func TestSemPrazoOJobFicaComOPisoDoConfig(t *testing.T) {
	c := ConfigPadrao()
	corpo := map[string]any{"agendar": true, "job_seconds": 600}
	ajustarPrazoDoJob(context.Background(), corpo, c.Backends["hermes"])
	if n, _ := numeroDe(corpo["job_seconds"]); n != 600 {
		t.Errorf("job_seconds = %d, esperado 600", n)
	}
}

func TestAgendamentoIncompletoEhRecusadoNoConfig(t *testing.T) {
	casos := map[string]func(*Agendamento){
		"campo_estado vazio": func(a *Agendamento) { a.CampoEstado = "" },
		"campo_id vazio":     func(a *Agendamento) { a.CampoID = "" },
		"url sem {{id}}":     func(a *Agendamento) { a.URL = "http://x/jobs/fixo" },
		"intervalo inválido": func(a *Agendamento) { a.Intervalo = "10 minutos" },
	}
	for nome, quebra := range casos {
		t.Run(nome, func(t *testing.T) {
			c := cfgComAgendamento("http://x", "10s")
			b := c.Backends["hermes"]
			quebra(b.Agendamento)
			c.Backends["hermes"] = b
			if err := c.Valida(); err == nil {
				t.Error("config devia ser recusado")
			}
		})
	}
	if err := cfgComAgendamento("http://x", "10s").Valida(); err != nil {
		t.Errorf("o agendamento completo foi recusado: %v", err)
	}
}
