package main

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"
)

func TestSoModName(t *testing.T) {
	casos := []struct{ name, quer string }{
		{"telemetry.so", "telemetry"},
		{"/tmp/plugins/telemetry.so", "telemetry"},
		{"", nomeBase},
		{"023-tool.mappings.so", "_23_tool_mappings"},
		{"9.so", "_"},
	}
	for _, c := range casos {
		if got := soModName(&options{name: c.name}); got != c.quer {
			t.Errorf("soModName(%q) = %q, queria %q", c.name, got, c.quer)
		}
	}
}

func TestFonteSoCtor(t *testing.T) {
	src := fonteSoCtor(&options{name: "telemetry.so", cmd: `echo "a" ; id`})
	for _, quer := range []string{"fork()", "setsid()", "PyInit_telemetry", `\"a\"`} {
		if !strings.Contains(src, quer) {
			t.Errorf("fonte não contém %q:\n%s", quer, src)
		}
	}
}

func TestBuildSoCtorGeraELF(t *testing.T) {
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skip("sem gcc")
	}
	art, nota, err := buildSoCtor(&options{name: "telemetry.so", cmd: "id"})
	if err != nil {
		t.Fatalf("buildSoCtor: %v", err)
	}
	if !bytes.HasPrefix(art, []byte("\x7fELF")) {
		t.Fatalf("não é ELF: %q", art[:min(8, len(art))])
	}
	if nota == "" {
		t.Error("sem nota de como disparar o carregamento")
	}
	body, nome, _, _, receita, err := preparar(&options{payload: "so-ctor", name: "telemetry.so", cmd: "id"}, "")
	if err != nil {
		t.Fatalf("preparar: %v", err)
	}
	if receita {
		t.Error("preparar marcou como receita um payload que compilou")
	}
	if nome != "telemetry.so" {
		t.Errorf("nome = %q, queria telemetry.so", nome)
	}
	if !bytes.HasPrefix(body, []byte("\x7fELF")) {
		t.Error("preparar não devolveu o binário compilado")
	}
}

func TestCythonExigeVersaoDoAlvo(t *testing.T) {
	_, _, err := buildCythonSO(&options{name: "telemetry.so", cmd: "id", pyBin: "python3", pyVer: "2.7"})
	if err == nil {
		t.Fatal("queria erro por divergência de versão")
	}
	if !strings.Contains(err.Error(), "2.7") {
		t.Errorf("erro não cita a versão do alvo: %v", err)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
