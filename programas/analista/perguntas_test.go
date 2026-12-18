package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPerguntasValidasDescartamOQueNaoDestrava(t *testing.T) {
	a := analistaDeTeste(t)
	out := a.perguntasValidas([]Pergunta{
		{Porque: "preciso saber", Chute: "assumo que não"},
		{Texto: "existe conta de teste?", Chute: "assumo que não"},
		{Texto: "existe conta de teste?", Porque: "destrava o painel"},
		{
			Texto:  "  existe conta de teste em /login? qual usuário e senha?  ",
			Porque: "  com login eu testo IDOR no painel  ",
			Chute:  "  sigo só pela superfície pública  ",
			Opcoes: []string{"não existe", " não existe ", "", "teste/teste123"},
		},
		{Texto: "o dominio hml.alvo.lab esta no escopo?", Porque: "evita varrer fora", Chute: "trato como fora"},
		{Texto: "terceira pergunta", Porque: "passa do teto", Chute: "nada"},
	})
	if len(out) != maxPerguntasPorConsulta {
		t.Fatalf("sobraram %d perguntas, esperava %d: %+v", len(out), maxPerguntasPorConsulta, out)
	}
	q := out[0]
	if q.Texto != "existe conta de teste em /login? qual usuário e senha?" {
		t.Errorf("texto não normalizado: %q", q.Texto)
	}
	if q.Porque != "com login eu testo IDOR no painel" || q.Chute != "sigo só pela superfície pública" {
		t.Errorf("porque/chute não normalizados: %+v", q)
	}
	if len(q.Opcoes) != 2 || q.Opcoes[0] != "não existe" || q.Opcoes[1] != "teste/teste123" {
		t.Errorf("opções não deduplicadas: %#v", q.Opcoes)
	}
}

func TestPerguntaSemChuteERecusada(t *testing.T) {
	a := analistaDeTeste(t)
	out := a.perguntasValidas([]Pergunta{
		{Texto: "qual o nome do cliente no relatório?", Porque: "a capa pede o nome"},
	})
	if len(out) != 0 {
		t.Fatalf("pergunta sem chute passou: %+v", out)
	}
}

func TestPerguntaRepetidaNaMesmaRespostaEntraUmaVez(t *testing.T) {
	a := analistaDeTeste(t)
	out := a.perguntasValidas([]Pergunta{
		{Texto: "existe conta de teste?", Porque: "destrava o painel", Chute: "assumo que não"},
		{Texto: "Existe Conta De Teste?", Porque: "destrava o painel", Chute: "assumo que não"},
	})
	if len(out) != 1 {
		t.Fatalf("a repetição não foi deduplicada: %+v", out)
	}
}

func TestPerguntaLongaECortada(t *testing.T) {
	a := analistaDeTeste(t)
	out := a.perguntasValidas([]Pergunta{
		{Texto: strings.Repeat("ab", maxRunasPergunta), Porque: "destrava algo", Chute: "assumo algo"},
	})
	if len(out) != 1 {
		t.Fatalf("a pergunta longa foi descartada em vez de cortada: %+v", out)
	}
	if n := len([]rune(out[0].Texto)); n != maxRunasPergunta+1 {
		t.Errorf("texto ficou com %d runas, esperava %d", n, maxRunasPergunta+1)
	}
}

func TestEscolhaSerializaAsPerguntas(t *testing.T) {
	b, err := json.Marshal(Escolha{
		Perguntas: []Pergunta{{Texto: "t", Porque: "p", Chute: "c", Opcoes: []string{"a"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, campo := range []string{`"perguntas"`, `"texto"`, `"porque"`, `"chute"`, `"opcoes"`} {
		if !strings.Contains(string(b), campo) {
			t.Errorf("falta %s no JSON de Escolha: %s", campo, b)
		}
	}
}

func TestPromptDeEscolherEnsinaAPerguntar(t *testing.T) {
	a := analistaDeTeste(t)
	p := a.promptEscolher("{}", "(nada)")
	for _, marca := range []string{`"perguntas"`, "chute", "conta de teste", "NÃO é pergunta"} {
		if !strings.Contains(p, marca) {
			t.Errorf("o prompt de escolher não menciona %q", marca)
		}
	}
}

func TestRespostasDoOperadorEntramNoPromptDeSistema(t *testing.T) {
	a := analistaDeTeste(t)
	if strings.Contains(a.personalidade(), "RESPOSTAS DO OPERADOR") {
		t.Fatal("o bloco apareceu sem resposta nenhuma")
	}
	a.ComRespostas([]ParRespondido{
		{Pergunta: "existe conta de teste?", Resposta: "sim: teste/teste123"},
		{Pergunta: "  ", Resposta: "descartada"},
		{Pergunta: "descartada", Resposta: "   "},
	})
	if len(a.respostas) != 1 {
		t.Fatalf("par pela metade não foi descartado: %+v", a.respostas)
	}
	sis := a.personalidade()
	for _, marca := range []string{"RESPOSTAS DO OPERADOR", "existe conta de teste?", "teste/teste123", "Não pergunte de novo"} {
		if !strings.Contains(sis, marca) {
			t.Errorf("o prompt de sistema não menciona %q", marca)
		}
	}
}
