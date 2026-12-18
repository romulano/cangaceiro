package main

import "testing"

func TestFlagRepetidaNaoSeparaPorVirgula(t *testing.T) {
	var l listaFlag
	accept := "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
	l.Set(accept)
	l.Set("Accept-Language: pt-BR,pt;q=0.7")
	if len(l) != 2 {
		t.Fatalf("virou %d header(s), queria 2: %v", len(l), l)
	}
	if l[0] != accept {
		t.Errorf("o header foi alterado: %q", l[0])
	}
	if _, err := novoPedido("http://alvo.lab/?a=1", "", "", l, ""); err != nil {
		t.Errorf("header com vírgula recusado: %v", err)
	}
}

func TestInjSeparaPorVirgula(t *testing.T) {
	var l listaCSV
	l.Set("query:a,query:b")
	if len(l) != 2 || l[0] != "query:a" || l[1] != "query:b" {
		t.Errorf("separação errada: %v", l)
	}
}
