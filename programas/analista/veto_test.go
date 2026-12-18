package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestVetosValidosDescartamOQueNaoDaParaAuditar(t *testing.T) {
	a := analistaDeTeste(t)
	out := a.vetosValidos([]Veto{
		{Porque: "não vale a pena"},
		{Alvo: "10.0.0.5"},
		{Alvo: " 104.21.92.81 ", Porque: " borda da Cloudflare "},
		{Ferramenta: "dirfuzz", Porque: "catch-all em tudo"},
		{Regra: "web-vhostfuzz", Porque: "vhost no CDN não diz nada"},
		{Alvo: "10.0.0.9", Porque: "quarto — passa do teto"},
	})
	if len(out) != maxVetosPorConsulta {
		t.Fatalf("sobraram %d vetos, esperava %d: %+v", len(out), maxVetosPorConsulta, out)
	}
	if out[0].Alvo != "104.21.92.81" || out[0].Porque != "borda da Cloudflare" {
		t.Errorf("o veto bom não foi normalizado: %+v", out[0])
	}
}

func TestVetoSerializaNoFormatoDaFila(t *testing.T) {
	b, err := json.Marshal(PedidoFila{
		Origem: "ia", Porque: "borda da Cloudflare",
		Vetar: &Veto{Alvo: "104.21.92.81", Porque: "borda da Cloudflare"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, campo := range []string{`"vetar"`, `"alvo"`, `"porque"`} {
		if !strings.Contains(string(b), campo) {
			t.Errorf("falta %s na linha da fila: %s", campo, b)
		}
	}
	b2, _ := json.Marshal(PedidoFila{Origem: "ia", Ferramenta: "dirfuzz"})
	if strings.Contains(string(b2), "vetar") {
		t.Errorf("pedido comum saiu com campo vetar: %s", b2)
	}
}

func TestPromptDeEscolherEnsinaOVeto(t *testing.T) {
	a := analistaDeTeste(t)
	p := a.promptEscolher("{}", "(nada)")
	for _, marca := range []string{`"vetar"`, "CDN", "Sua palavra vence", "porque"} {
		if !strings.Contains(p, marca) {
			t.Errorf("o prompt de escolher não menciona %q", marca)
		}
	}
}
