package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func analistaComResposta(t *testing.T, resposta string) *Analista {
	t.Helper()
	dir := t.TempDir()
	arq := filepath.Join(dir, "resposta.json")
	if err := os.WriteFile(arq, []byte("```json\n"+resposta+"\n```\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := ConfigPadrao()
	cfg.Backend = "comando"
	cfg.Backends["comando"] = Backend{
		Tipo: "comando", Argv: []string{"cat", arq}, Stdin: "{{prompt}}",
		Resposta: RespostaMapa{Texto: "stdout"},
	}
	a, err := NovoAnalista(cfg, NovosTrilhos(cfg, dir, nil), nil, NovaSaida(false))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestVerboForaDoVocabularioDoGateEhDescartado(t *testing.T) {
	a := analistaComResposta(t, `{"decisoes":[
	  {"verbo":"descartar_cluster","cluster":1,"porque":"1163 respostas com len 362 idêntico"},
	  {"verbo":"promover","chave":"x","porque":"verbo do g3, pedido no g2"},
	  {"verbo":"rm -rf /","porque":"nem verbo é"},
	  {"verbo":"refazer","argv":["-fs","362"],"porque":"filtrar o gabarito"}
	]}`)

	au, err := a.Auditar(context.Background(), GateLote, `{"total":133635}`)
	if err != nil {
		t.Fatal(err)
	}
	if len(au.Decisoes) != 2 {
		t.Fatalf("sobraram %d decisões, esperava 2: %+v", len(au.Decisoes), au.Decisoes)
	}
	for _, d := range au.Decisoes {
		if !vocabulario[GateLote][d.Verbo] {
			t.Errorf("verbo %q atravessou o gate %s", d.Verbo, GateLote)
		}
	}
}

func TestDecisaoSemMotivoEhDescartada(t *testing.T) {
	a := analistaComResposta(t, `{"decisoes":[
	  {"verbo":"descartar_cluster","cluster":0,"porque":"   "},
	  {"verbo":"manter_cluster","cluster":1,"porque":"títulos distintos em 40 respostas"}
	]}`)
	au, err := a.Auditar(context.Background(), GateLote, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	if len(au.Decisoes) != 1 || au.Decisoes[0].Verbo != "manter_cluster" {
		t.Fatalf("filtro do motivo falhou: %+v", au.Decisoes)
	}
}

func TestSeguirNaoViraDecisao(t *testing.T) {
	a := analistaComResposta(t, `{"decisoes":[{"verbo":"seguir","porque":"a triagem acertou"}],"nota":"lote limpo"}`)
	au, err := a.Auditar(context.Background(), GateLote, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	if len(au.Decisoes) != 0 {
		t.Errorf("seguir virou decisão: %+v", au.Decisoes)
	}
	if au.Nota != "lote limpo" {
		t.Errorf("a nota se perdeu: %q", au.Nota)
	}
	if len(a.memoria) != 0 {
		t.Errorf("seguir entrou na memória: %+v", a.memoria)
	}
}

func TestGateDesconhecidoNaoChegaAoModelo(t *testing.T) {
	a := analistaComResposta(t, `{"decisoes":[]}`)
	if _, err := a.Auditar(context.Background(), "g9-inventado", `{}`); err == nil {
		t.Fatal("gate inventado passou")
	}
}

func TestMemoriaSeletivaTemTetoECortaOMotivo(t *testing.T) {
	a := analistaDeTeste(t)
	longo := strings.Repeat("x", maxPorqueLembrado+50)
	for i := 0; i < maxLembretes+7; i++ {
		a.lembrar(GateFato, []Decisao{{Verbo: "descartar", Chave: "fato", Porque: longo}})
	}
	if len(a.memoria) != maxLembretes {
		t.Fatalf("memória com %d lembretes, teto é %d", len(a.memoria), maxLembretes)
	}
	if l := a.memoria[0]; len(l.Porque) > maxPorqueLembrado+len("…") {
		t.Errorf("motivo não foi cortado: %d caracteres", len(l.Porque))
	}
	if !strings.Contains(a.blocoMemoria(), "descartar") {
		t.Error("o bloco de memória não cita o veredito")
	}
}

func TestDecisaoSerializaNoContratoDoSocket(t *testing.T) {
	c := 1
	b, err := json.Marshal(RespostaGate{
		ID: "7", OK: true,
		Decisoes: []Decisao{{Verbo: "descartar_cluster", Cluster: &c, Porque: "len idêntico", Reverter: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, campo := range []string{`"verbo"`, `"porque"`, `"cluster":1`, `"reverter":true`, `"ok":true`} {
		if !strings.Contains(string(b), campo) {
			t.Errorf("falta %s na resposta do gate: %s", campo, b)
		}
	}
}
