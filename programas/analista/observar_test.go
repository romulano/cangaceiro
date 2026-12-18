package main

import (
	"os"
	"path/filepath"
	"testing"
)

func obsDeTeste(t *testing.T) *Observador {
	t.Helper()
	cfg := ConfigPadrao()
	tr := NovosTrilhos(cfg, t.TempDir(), nil)
	a, err := NovoAnalista(cfg, tr, nil, NovaSaida(false))
	if err != nil {
		t.Fatal(err)
	}
	return NovoObservador(a, NovaSaida(false), "", "", 0, true)
}

func TestGatilhosDisparamSoNoQueImporta(t *testing.T) {
	o := obsDeTeste(t)
	casos := []struct {
		nome  string
		ev    Evento
		vale  bool
		gatil string
	}{
		{"achado high", Evento{Kind: "achado", Sev: "high", FType: "a", Title: "t"}, true, "achado"},
		{"achado med", Evento{Kind: "achado", Sev: "med", FType: "b"}, true, "achado"},
		{"achado low", Evento{Kind: "achado", Sev: "low", FType: "c"}, false, ""},
		{"achado info", Evento{Kind: "achado", Sev: "info", FType: "d"}, false, ""},
		{"ação mudou nada", Evento{Kind: "acao.terminada", Fatos: 3}, false, ""},
		{"ação muda", Evento{Kind: "acao.terminada", Mudo: true, Linhas: 2, Ferrament: "dirfuzz"}, true, "mudo"},
		{"emperrou", Evento{Kind: "emperrou", SemFato: 5}, true, "emperrou"},
		{"orçamento 30%", Evento{Kind: "orcamento", GastoPct: 30}, false, ""},
		{"orçamento 50%", Evento{Kind: "orcamento", GastoPct: 50, Restante: "20m"}, true, "orcamento"},
		{"orçamento 80%", Evento{Kind: "orcamento", GastoPct: 80, Restante: "8m"}, true, "orcamento"},
		{"ponto fixo", Evento{Kind: "pontofixo", Dormentes: 31}, true, "pontofixo"},
		{"despacho", Evento{Kind: "acao.despachada"}, false, ""},
		{"onda", Evento{Kind: "onda"}, false, ""},
	}
	for _, c := range casos {
		t.Run(c.nome, func(t *testing.T) {
			g, vale := o.avaliar(c.ev)
			if vale != c.vale {
				t.Fatalf("vale = %v, queria %v", vale, c.vale)
			}
			if vale && g.Nome != c.gatil {
				t.Errorf("gatilho = %q, queria %q", g.Nome, c.gatil)
			}
			if vale && g.Porque == "" {
				t.Error("gatilho sem explicação")
			}
		})
	}
}

func TestAchadoRepetidoNaoDisparaDeNovo(t *testing.T) {
	o := obsDeTeste(t)
	ev := Evento{Kind: "achado", Sev: "high", FType: "dotfile", URL: "http://a/.env", Host: "a"}
	if _, vale := o.avaliar(ev); !vale {
		t.Fatal("o primeiro não disparou")
	}
	if _, vale := o.avaliar(ev); vale {
		t.Error("o mesmo achado disparou duas vezes")
	}
	ev2 := ev
	ev2.FType = "git-exposto"
	if _, vale := o.avaliar(ev2); !vale {
		t.Error("achado diferente não disparou")
	}
}

func TestLerDesdeAguentaLinhaPelaMetade(t *testing.T) {
	p := filepath.Join(t.TempDir(), "eventos.ndjson")
	completo := `{"seq":1,"kind":"inicio"}` + "\n" + `{"seq":2,"kind":"achado","sev":"high"}` + "\n"
	metade := `{"seq":3,"kind":"acao.ter`
	if err := os.WriteFile(p, []byte(completo+metade), 0o644); err != nil {
		t.Fatal(err)
	}
	evs, off, restos, err := lerDesde(p, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 {
		t.Fatalf("%d eventos, queria 2", len(evs))
	}
	if string(restos) != metade {
		t.Errorf("resto = %q, queria %q", restos, metade)
	}

	f, _ := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0o644)
	_, _ = f.WriteString("minada\",\"fatos\":0}\n")
	_ = f.Close()

	evs2, _, restos2, err := lerDesde(p, off, restos)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs2) != 1 || evs2[0].Seq != 3 || evs2[0].Kind != "acao.terminada" {
		t.Fatalf("segunda leitura: %+v", evs2)
	}
	if len(restos2) != 0 {
		t.Errorf("sobrou resto: %q", restos2)
	}
}

func TestLerDesdeRecomecaSeOArquivoEncolheu(t *testing.T) {
	p := filepath.Join(t.TempDir(), "e.ndjson")
	_ = os.WriteFile(p, []byte(`{"seq":1,"kind":"a"}`+"\n"+`{"seq":2,"kind":"b"}`+"\n"), 0o644)
	_, off, _, _ := lerDesde(p, 0, nil)
	_ = os.WriteFile(p, []byte(`{"seq":1,"kind":"novo"}`+"\n"), 0o644)
	evs, _, _, err := lerDesde(p, off, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 || evs[0].Kind != "novo" {
		t.Errorf("não recomeçou: %+v", evs)
	}
}

func TestEscreverEnaFila(t *testing.T) {
	p := filepath.Join(t.TempDir(), "fila.ndjson")
	if err := appendFila(p, PedidoFila{Origem: "ia", Ferramenta: "dirfuzz", Porque: "x"}); err != nil {
		t.Fatal(err)
	}
	if err := appendFila(p, PedidoFila{Origem: "ia", Orcamento: "10m", Porque: "y"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	linhas := 0
	for _, c := range string(b) {
		if c == '\n' {
			linhas++
		}
	}
	if linhas != 2 {
		t.Errorf("%d linhas", linhas)
	}
}

func TestSoOpinarNaoEscreveNaFila(t *testing.T) {
	dir := t.TempDir()
	fila := filepath.Join(dir, "fila.ndjson")
	o := obsDeTeste(t)
	o.fila, o.soOpinar = fila, true
	o.escrever(PedidoFila{Ferramenta: "dirfuzz"})
	if _, err := os.Stat(fila); !os.IsNotExist(err) {
		t.Error("escreveu na fila em modo só-opinar")
	}
	o.soOpinar = false
	o.escrever(PedidoFila{Ferramenta: "dirfuzz"})
	if _, err := os.Stat(fila); err != nil {
		t.Error("não escreveu na fila com o modo ligado")
	}
}

func TestParaDePerguntarQuandoAIARepete(t *testing.T) {
	o := obsDeTeste(t)
	acoes := []Acao{{Ferramenta: "dirfuzz", Args: []string{"-u", "http://a/FUZZ"}, Porque: "x"}}
	o.enfileirarAcoes(acoes)
	if o.girandoEmFalso {
		t.Fatal("marcou giro em falso na primeira proposta")
	}
	o.enfileirarAcoes(acoes)
	if !o.girandoEmFalso {
		t.Error("não detectou a repetição")
	}

	o2 := obsDeTeste(t)
	o2.enfileirarAcoes(acoes)
	o2.fatosDesde = 3
	o2.enfileirarAcoes(acoes)
	if o2.girandoEmFalso {
		t.Error("marcou giro em falso mesmo com fato novo entre as propostas")
	}
}

func TestPedidoDeTempoSoNoGatilhoCerto(t *testing.T) {
	o := obsDeTeste(t)
	o.fila = filepath.Join(t.TempDir(), "f.ndjson")
	o.soOpinar = false
	e := &Escolha{Orcamento: &PedidoOrcamento{Pedir: "15m", Porque: "faltou fechar o dirfuzz"}}

	o.talvezPedirTempo([]Gatilho{{Nome: "achado"}}, e)
	if o.extensoes != 0 {
		t.Error("pediu tempo fora do gatilho de orçamento")
	}
	o.talvezPedirTempo([]Gatilho{{Nome: "orcamento"}}, e)
	if o.extensoes != 1 {
		t.Fatalf("extensões = %d, queria 1", o.extensoes)
	}
	for i := 0; i < 5; i++ {
		o.talvezPedirTempo([]Gatilho{{Nome: "orcamento"}}, e)
	}
	if o.extensoes > maxExtensoes {
		t.Errorf("extensões = %d, o teto é %d", o.extensoes, maxExtensoes)
	}

	o2 := obsDeTeste(t)
	o2.fila = filepath.Join(t.TempDir(), "g.ndjson")
	o2.soOpinar = false
	o2.talvezPedirTempo([]Gatilho{{Nome: "orcamento"}},
		&Escolha{Orcamento: &PedidoOrcamento{Pedir: "meia hora", Porque: "x"}})
	if o2.extensoes != 0 {
		t.Error("pedido ilegível gastou uma extensão")
	}
}

func TestTetoDeAcoesPorConsulta(t *testing.T) {
	o := obsDeTeste(t)
	o.fila = filepath.Join(t.TempDir(), "f.ndjson")
	o.soOpinar = false
	var muitas []Acao
	for i := 0; i < 12; i++ {
		muitas = append(muitas, Acao{Ferramenta: "dirfuzz", Args: []string{"-u", string(rune('a' + i))}})
	}
	o.enfileirarAcoes(muitas)
	b, _ := os.ReadFile(o.fila)
	linhas := 0
	for _, c := range string(b) {
		if c == '\n' {
			linhas++
		}
	}
	if linhas != maxAcoesPorConsulta {
		t.Errorf("%d ações enfileiradas, o teto é %d", linhas, maxAcoesPorConsulta)
	}
}
