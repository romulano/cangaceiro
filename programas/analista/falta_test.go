package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPedidoDeFerramentaQueFaltaEhAceito(t *testing.T) {
	a := analistaDeTeste(t)
	out := a.faltasValidas([]FaltaFerramenta{{
		Nome:   "mssqlprobe",
		Porque: "1433/tcp aberta e nenhuma ferramenta da lista fala TDS",
		Faz:    "autentica no MSSQL com usuário e senha e diz se a credencial foi aceita",
		Porta:  1433,
	}})
	if len(out) != 1 {
		t.Fatalf("o pedido legítimo foi descartado: %+v", out)
	}
	if out[0].Nome != "mssqlprobe" || out[0].Porta != 1433 {
		t.Errorf("pedido alterado: %+v", out[0])
	}
}

func TestFerramentaQueJaExisteNaoEhLacuna(t *testing.T) {
	raiz := raizDoArsenal(t)
	cfg := ConfigPadrao()
	a, err := NovoAnalista(cfg, NovosTrilhos(cfg, raiz, nil), nil, NovaSaida(true))
	if err != nil {
		t.Fatal(err)
	}
	existentes := a.ferramentas()
	if len(existentes) == 0 {
		t.Skip("sem arsenal no disco para este teste")
	}
	out := a.faltasValidas([]FaltaFerramenta{{
		Nome: existentes[0], Porque: "quero de novo", Faz: "fazer o que ela já faz", Porta: 80,
	}})
	if len(out) != 0 {
		t.Fatalf("aceitou pedir uma ferramenta que já existe (%s)", existentes[0])
	}
}

func TestNomeMaiusculoEhNormalizadoENaoRecusado(t *testing.T) {
	a := analistaDeTeste(t)
	out := a.faltasValidas([]FaltaFerramenta{{
		Nome: "  MSSQLProbe  ", Porque: "1433 aberta e nada fala TDS",
		Faz: "autentica e diz se a credencial foi aceita", Porta: 1433,
	}})
	if len(out) != 1 {
		t.Fatalf("o nome com maiúscula foi recusado em vez de normalizado: %+v", out)
	}
	if out[0].Nome != "mssqlprobe" {
		t.Errorf("nome não normalizado: %q", out[0].Nome)
	}
}

func TestPedidoPelaMetadeEhRecusado(t *testing.T) {
	a := analistaDeTeste(t)
	casos := []struct {
		nome string
		f    FaltaFerramenta
	}{
		{"sem porta", FaltaFerramenta{Nome: "mssqlprobe", Porque: "1433 aberta e nada fala TDS", Faz: "autentica e diz se aceitou"}},
		{"sem porque", FaltaFerramenta{Nome: "mssqlprobe", Faz: "autentica e diz se aceitou", Porta: 1433}},
		{"sem faz", FaltaFerramenta{Nome: "mssqlprobe", Porque: "1433 aberta e nada fala TDS", Porta: 1433}},
		{"nome com espaço", FaltaFerramenta{Nome: "mssql probe", Porque: "1433 aberta e nada fala TDS", Faz: "autentica e diz", Porta: 1433}},
		{"nome curto", FaltaFerramenta{Nome: "ms", Porque: "1433 aberta e nada fala TDS", Faz: "autentica e diz", Porta: 1433}},
		{"porta absurda", FaltaFerramenta{Nome: "mssqlprobe", Porque: "1433 aberta e nada fala TDS", Faz: "autentica e diz", Porta: 99999}},
	}
	for _, c := range casos {
		if out := a.faltasValidas([]FaltaFerramenta{c.f}); len(out) != 0 {
			t.Errorf("%s: devia ser recusado, passou: %+v", c.nome, out)
		}
	}
}

func TestTetoDeUmPedidoPorConsulta(t *testing.T) {
	a := analistaDeTeste(t)
	bom := func(n string, p int) FaltaFerramenta {
		return FaltaFerramenta{Nome: n, Porque: "porta " + n + " aberta e nada fala o protocolo", Faz: "autentica e diz se aceitou", Porta: p}
	}
	out := a.faltasValidas([]FaltaFerramenta{bom("mssqlprobe", 1433), bom("winrmprobe", 5985)})
	if len(out) != maxFaltasPorConsulta {
		t.Fatalf("passaram %d pedidos, o teto é %d", len(out), maxFaltasPorConsulta)
	}
}

func TestFaltaSerializaNoFormatoDoMotor(t *testing.T) {
	b, err := json.Marshal(Escolha{Faltas: []FaltaFerramenta{{
		Nome: "mssqlprobe", Porque: "p", Faz: "f", Alvo: "172.20.15.9", Porta: 1433,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, campo := range []string{`"falta"`, `"nome"`, `"porque"`, `"faz"`, `"alvo"`, `"porta"`} {
		if !strings.Contains(string(b), campo) {
			t.Errorf("falta %s no JSON: %s", campo, b)
		}
	}
}

func TestPromptEnsinaAPedirFerramenta(t *testing.T) {
	a := analistaDeTeste(t)
	p := a.promptEscolher("{}", "(nada)")
	for _, marca := range []string{`"falta"`, "mssqlprobe", "1433", "mysqlbrute", "NÃO EXISTE"} {
		if !strings.Contains(p, marca) {
			t.Errorf("o prompt não menciona %q", marca)
		}
	}
}
