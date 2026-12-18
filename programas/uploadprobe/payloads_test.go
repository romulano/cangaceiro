package main

import (
	"strings"
	"testing"
)

func TestTodoPayloadGeraConteudo(t *testing.T) {
	o := &options{cmd: "id", lhost: "10.8.0.5", lport: 4444}
	for _, p := range catalogoPayloads {
		corpo, _ := p.Gen(o)
		if strings.TrimSpace(corpo) == "" {
			t.Errorf("payload %q gerou conteúdo vazio", p.Nome)
		}
	}
}

func TestReverseShellRecebeDestino(t *testing.T) {
	o := &options{cmd: "id", lhost: "192.0.2.9", lport: 1337}
	for _, p := range catalogoPayloads {
		if !strings.Contains(p.Nome, "rev") && p.Nome != "so-preload" {
			continue
		}
		corpo, _ := p.Gen(o)
		if strings.Contains(corpo, "LHOST") || strings.Contains(corpo, "LPORT") {
			t.Errorf("%q não substituiu os marcadores: %q", p.Nome, corpo)
		}
		if !strings.Contains(corpo, "192.0.2.9") || !strings.Contains(corpo, "1337") {
			t.Errorf("%q não trouxe IP/porta: %q", p.Nome, corpo)
		}
	}
}

func TestWebshellPHP(t *testing.T) {
	o := &options{cmd: "whoami"}
	p, _ := acharPayload("php")
	corpo, _ := p.Gen(o)
	if !strings.Contains(corpo, "whoami") || !strings.Contains(corpo, "$_REQUEST['cmd']") {
		t.Errorf("webshell php sem cmd/param: %q", corpo)
	}
}

func TestPthUmaLinha(t *testing.T) {
	o := &options{cmd: "id > /tmp/x"}
	p, _ := acharPayload("python-pth")
	corpo, _ := p.Gen(o)
	corpo = strings.TrimRight(corpo, "\n")
	if strings.Contains(corpo, "\n") {
		t.Errorf(".pth com mais de uma linha: %q", corpo)
	}
	if !strings.HasPrefix(corpo, "import ") {
		t.Errorf(".pth precisa começar com import: %q", corpo)
	}
}

func TestBuildersMarcados(t *testing.T) {
	querem := map[string]bool{"phar": true, "python-pyc": true, "python-so": true,
		"war": true, "java-rev": true, "so-preload": true}
	for _, p := range catalogoPayloads {
		if querem[p.Nome] && !p.Builder {
			t.Errorf("%q devia ser Builder", p.Nome)
		}
	}
}

func TestMagicBytes(t *testing.T) {
	if !strings.HasPrefix(string(magicBytes("gif")), "GIF89a") {
		t.Error("magic gif errado")
	}
	if magicBytes("png")[0] != 0x89 {
		t.Error("magic png errado")
	}
}

func TestNormExt(t *testing.T) {
	casos := map[string]string{"php": ".php", ".php": ".php", "": ""}
	for in, want := range casos {
		if got := normExt(in); got != want {
			t.Errorf("normExt(%q)=%q, quero %q", in, got, want)
		}
	}
}
