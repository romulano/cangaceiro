package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func motorFalso(t *testing.T, registro, corpo string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "motor-falso")
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$*\" >> " + registro + "\n" +
		corpo
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func chamadas(t *testing.T, registro string) []string {
	t.Helper()
	b, err := os.ReadFile(registro)
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

func diario(t *testing.T, out string) []map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(out, "vigia.ndjson"))
	if err != nil {
		t.Fatalf("o diário não foi escrito: %v", err)
	}
	var evs []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("linha de diário inválida %q: %v", l, err)
		}
		evs = append(evs, m)
	}
	return evs
}

func kinds(evs []map[string]any) []string {
	var out []string
	for _, e := range evs {
		out = append(out, e["kind"].(string))
	}
	return out
}

func TestRecusaArgumentosAmbiguos(t *testing.T) {
	casos := []struct {
		nome   string
		argv   []string
		espera string
	}{
		{"sem out", []string{"--", "10.0.0.5"}, "-out é obrigatório"},
		{"sem alvo", []string{"-out", "x", "--"}, "falta o alvo"},
		{"out duplicado", []string{"-out", "x", "--", "10.0.0.5", "-out", "y"}, "-out"},
		{"ctf junto", []string{"-out", "x", "--", "10.0.0.5", "-ctf", "341"}, "-ctf"},
		{"trainer junto", []string{"-out", "x", "--", "10.0.0.5", "-trainer", "9"}, "-trainer"},
		{"alvo antes do --", []string{"-out", "x", "10.0.0.5"}, "DEPOIS de `--`"},
		{"tentativas invalida", []string{"-out", "x", "-tentativas", "abc", "--", "a"}, "-tentativas"},
		{"prazo invalido", []string{"-out", "x", "-prazo", "10", "--", "a"}, "-prazo"},
	}
	for _, c := range casos {
		_, err := parseArgs(c.argv)
		if err == nil {
			t.Errorf("%s: esperava recusa", c.nome)
			continue
		}
		if !strings.Contains(err.Error(), c.espera) {
			t.Errorf("%s: o erro não cita %q: %v", c.nome, c.espera, err)
		}
	}
}

func TestMotorQueTerminaNaoERelancado(t *testing.T) {
	out := t.TempDir()
	reg := filepath.Join(t.TempDir(), "chamadas")
	m := motorFalso(t, reg, "exit 0\n")

	v, err := parseArgs([]string{"-out", out, "-motor", m, "--", "10.0.0.5", "-ia"})
	if err != nil {
		t.Fatal(err)
	}
	if c := v.rodar(); c != 0 {
		t.Fatalf("código %d, esperava 0", c)
	}
	if n := len(chamadas(t, reg)); n != 1 {
		t.Fatalf("o motor foi chamado %d vezes; terminar não se relança", n)
	}
	if !strings.Contains(chamadas(t, reg)[0], "-out "+out) {
		t.Errorf("o -out não chegou ao motor: %q", chamadas(t, reg)[0])
	}
	if strings.Contains(chamadas(t, reg)[0], "-retomar") {
		t.Errorf("a PRIMEIRA corrida não retoma nada: %q", chamadas(t, reg)[0])
	}
}

func TestCrashERetomadoComRetomar(t *testing.T) {
	out := t.TempDir()
	reg := filepath.Join(t.TempDir(), "chamadas")
	corpo := "mkdir -p " + out + "/logs\n" +
		"if [ ! -f " + out + "/logs/01.txt ]; then echo linha > " + out + "/logs/01.txt; exit 3; fi\n" +
		"exit 0\n"
	m := motorFalso(t, reg, corpo)

	v, err := parseArgs([]string{"-out", out, "-motor", m, "--", "10.0.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	v.esperaCurta = time.Millisecond
	if c := v.rodar(); c != 0 {
		t.Fatalf("código %d, esperava 0 — a segunda tentativa terminou bem", c)
	}
	ch := chamadas(t, reg)
	if len(ch) != 2 {
		t.Fatalf("o motor foi chamado %d vezes, esperava 2: %v", len(ch), ch)
	}
	if !strings.Contains(ch[1], "-retomar "+out) {
		t.Errorf("o relance não retomou a corrida: %q", ch[1])
	}
	k := strings.Join(kinds(diario(t, out)), ",")
	for _, esperado := range []string{"vigia.crash", "vigia.relanca", "vigia.fim"} {
		if !strings.Contains(k, esperado) {
			t.Errorf("o diário não registrou %s: %s", esperado, k)
		}
	}
}

func TestSemLogNaoPassaRetomar(t *testing.T) {
	out := t.TempDir()
	reg := filepath.Join(t.TempDir(), "chamadas")
	m := motorFalso(t, reg, "if [ ! -f "+out+"/marca ]; then touch "+out+"/marca; exit 4; fi\nexit 0\n")

	v, err := parseArgs([]string{"-out", out, "-motor", m, "--", "10.0.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	v.esperaCurta = time.Millisecond
	v.rodar()
	ch := chamadas(t, reg)
	if len(ch) != 2 {
		t.Fatalf("esperava 2 chamadas, veio %d: %v", len(ch), ch)
	}
	if strings.Contains(ch[1], "-retomar") {
		t.Errorf("retomou uma pasta sem log: %q", ch[1])
	}
}

func TestDesisteDepoisDasTentativas(t *testing.T) {
	out := t.TempDir()
	reg := filepath.Join(t.TempDir(), "chamadas")
	m := motorFalso(t, reg, "exit 9\n")

	v, err := parseArgs([]string{"-out", out, "-motor", m, "-tentativas", "2", "--", "10.0.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	v.esperaCurta = time.Millisecond
	if c := v.rodar(); c != 1 {
		t.Fatalf("código %d, esperava 1 — desistir é falha", c)
	}
	if n := len(chamadas(t, reg)); n != 3 {
		t.Fatalf("chamou %d vezes, esperava 3 (a original + 2 tentativas)", n)
	}
	k := strings.Join(kinds(diario(t, out)), ",")
	if !strings.Contains(k, "vigia.desistiu") {
		t.Errorf("o diário não diz que desistiu: %s", k)
	}
}

func TestTentativasZeroNaoRelanca(t *testing.T) {
	out := t.TempDir()
	reg := filepath.Join(t.TempDir(), "chamadas")
	m := motorFalso(t, reg, "exit 7\n")
	v, err := parseArgs([]string{"-out", out, "-motor", m, "-tentativas", "0", "--", "10.0.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	if c := v.rodar(); c != 1 {
		t.Fatalf("código %d, esperava 1", c)
	}
	if n := len(chamadas(t, reg)); n != 1 {
		t.Fatalf("chamou %d vezes com -tentativas 0", n)
	}
}

func TestPrazoPedeQueOMotorTermineEEsperaORelatorio(t *testing.T) {
	out := t.TempDir()
	reg := filepath.Join(t.TempDir(), "chamadas")
	corpo := "trap 'echo relatorio > " + out + "/motor-decisoes.md; exit 0' INT\n" +
		"i=0; while [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done\nexit 0\n"
	m := motorFalso(t, reg, corpo)

	v, err := parseArgs([]string{"-out", out, "-motor", m, "-prazo", "300ms", "-graca", "5s", "--", "10.0.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	inicio := time.Now()
	if c := v.rodar(); c != 0 {
		t.Fatalf("código %d, esperava 0 — prazo vencido com relatório escrito não é falha", c)
	}
	if d := time.Since(inicio); d > 4*time.Second {
		t.Errorf("demorou %s: esperou a graça inteira em vez de o motor sair", d)
	}
	if _, err := os.Stat(filepath.Join(out, "motor-decisoes.md")); err != nil {
		t.Errorf("o motor não teve tempo de escrever o relatório: %v", err)
	}
	if n := len(chamadas(t, reg)); n != 1 {
		t.Errorf("prazo vencido não se relança: %d chamadas", n)
	}
	k := strings.Join(kinds(diario(t, out)), ",")
	if !strings.Contains(k, "vigia.prazo") {
		t.Errorf("o diário não registrou o prazo: %s", k)
	}
	if strings.Contains(k, "vigia.mata") {
		t.Errorf("matou um motor que saiu sozinho dentro da graça: %s", k)
	}
}

func TestMotorQueIgnoraOPedidoEMortoDepoisDaGraca(t *testing.T) {
	out := t.TempDir()
	reg := filepath.Join(t.TempDir(), "chamadas")
	m := motorFalso(t, reg, "trap '' INT\ni=0; while [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done\n")

	v, err := parseArgs([]string{"-out", out, "-motor", m, "-prazo", "200ms", "-graca", "400ms", "--", "10.0.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	v.rodar()
	k := strings.Join(kinds(diario(t, out)), ",")
	if !strings.Contains(k, "vigia.mata") {
		t.Errorf("o motor que ignorou o SIGINT não foi morto: %s", k)
	}
}
