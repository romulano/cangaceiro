package main

import (
	"os"
	"strings"
	"testing"
)

func raizDoArsenal(t *testing.T) string {
	t.Helper()
	for _, p := range []string{"..", "/opt/programas", "/repo/programas"} {
		if _, err := os.Stat(p + "/portscan/portscan"); err == nil {
			return p
		}
	}
	t.Skip("arsenal não compilado (precisa de programas/portscan/portscan)")
	return ""
}

func TestFlagQueAFerramentaNaoAceitaERecusada(t *testing.T) {
	raiz := raizDoArsenal(t)
	tr := NovosTrilhos(ConfigPadrao(), raiz, []string{"172.20.15.9"})

	casos := []struct {
		ferramenta string
		args       []string
		recusa     bool
		porque     string
	}{
		{"portscan", []string{"-t", "172.20.15.9", "-p-"}, true,
			"o -t não existe no portscan: foi o erro medido na corrida real"},
		{"portscan", []string{"--alvo", "172.20.15.9"}, true,
			"--alvo não existe em ferramenta nenhuma deste arsenal"},
		{"portscan", []string{"-p-", "--open", "172.20.15.9"}, false,
			"forma correta: alvo posicional"},
		{"portscan", []string{"--top-ports", "1000", "172.20.15.9"}, false,
			"--top-ports existe e é de duas palavras"},
		{"portscan", []string{"-T3", "172.20.15.9"}, false,
			"a ajuda escreve -T<0-5>; o argv escreve -T3 — recusar isto seria o erro caro"},
		{"portscan", []string{"-sV", "-p", "445", "172.20.15.9"}, false, "flags reais"},
		{"smbinfo", []string{"172.20.15.9"}, false, "alvo posicional, sem flag nenhuma"},
		{"dirfuzz", []string{"-u", "http://172.20.15.9/FUZZ", "-t", "40"}, false,
			"no dirfuzz o -t EXISTE (threads) — é de onde a IA tirou a analogia errada"},
	}
	for _, c := range casos {
		_, motivo := tr.Conferir(c.ferramenta, c.args)
		switch {
		case c.recusa && motivo == "":
			t.Errorf("%s %v: devia recusar (%s)", c.ferramenta, c.args, c.porque)
		case !c.recusa && motivo != "":
			t.Errorf("%s %v: recusou por engano (%s): %s", c.ferramenta, c.args, c.porque, motivo)
		}
	}
}

func TestARecusaTrazALinhaDeUso(t *testing.T) {
	raiz := raizDoArsenal(t)
	tr := NovosTrilhos(ConfigPadrao(), raiz, []string{"172.20.15.9"})
	_, motivo := tr.Conferir("portscan", []string{"-t", "172.20.15.9"})
	if motivo == "" {
		t.Fatal("não recusou")
	}
	for _, esperado := range []string{"portscan", "-t", "o uso é"} {
		if !strings.Contains(motivo, esperado) {
			t.Errorf("a recusa não menciona %q: %s", esperado, motivo)
		}
	}
	if !strings.Contains(motivo, "<alvo>") {
		t.Errorf("a recusa não mostra onde o alvo entra: %s", motivo)
	}
}

func TestSemAjudaNaoConfere(t *testing.T) {
	tr := NovosTrilhos(ConfigPadrao(), t.TempDir(), nil)
	if _, motivo := tr.Conferir("portscan", []string{"-t", "x"}); motivo == "" {
		t.Error("ferramenta ausente devia ser recusada pela lista branca")
	}
	if flag, _ := tr.FlagDesconhecida("naoexiste", []string{"-qualquercoisa"}); flag != "" {
		t.Errorf("afirmou sobre ferramenta sem ajuda: %q", flag)
	}
}

func TestLinhaDeUsoSaiDaAjudaReal(t *testing.T) {
	raiz := raizDoArsenal(t)
	tr := NovosTrilhos(ConfigPadrao(), raiz, nil)
	casos := map[string]string{
		"portscan": "<alvo>",
		"dirfuzz":  "-u",
		"smbinfo":  "<alvo>",
	}
	for ferr, marca := range casos {
		uso := tr.UsoDe(ferr)
		if uso == "" {
			t.Errorf("%s: sem linha de uso", ferr)
			continue
		}
		if !strings.HasPrefix(uso, ferr) {
			t.Errorf("%s: a linha de uso não começa com o nome: %q", ferr, uso)
		}
		if !strings.Contains(uso, marca) {
			t.Errorf("%s: a linha de uso não tem %q: %q", ferr, marca, uso)
		}
	}
}

func TestNormalizacaoDeFlag(t *testing.T) {
	for arg, eh := range map[string]bool{
		"-p": true, "--open": true, "-p-": true, "-T3": true,
		"-5": false, "-": false, "--": false, "172.20.15.9": false, "": false,
	} {
		if got := ehFlag(arg); got != eh {
			t.Errorf("ehFlag(%q) = %v", arg, got)
		}
	}
	formas := nomeDaFlag("-T3")
	if len(formas) != 2 || formas[0] != "-T3" || formas[1] != "-T" {
		t.Errorf("nomeDaFlag(-T3) = %#v", formas)
	}
	if f := nomeDaFlag("--rate=10"); f[0] != "--rate" {
		t.Errorf("nomeDaFlag(--rate=10) = %#v", f)
	}
}
