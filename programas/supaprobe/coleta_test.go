package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCurlComChaveLevaAChaveInteira(t *testing.T) {
	o := &opcoes{url: "http://alvo-a.lab:8000", key: "eyJhbGciOiJIUzI1NiJ9.abc.def"}
	got := curlComChave(o, "/rest/v1/access_logs?select=*")
	for _, quer := range []string{
		`-H "apikey: eyJhbGciOiJIUzI1NiJ9.abc.def"`,
		`-H "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def"`,
		`'http://alvo-a.lab:8000/rest/v1/access_logs?select=*'`,
	} {
		if !strings.Contains(got, quer) {
			t.Errorf("faltou %q no comando: %s", quer, got)
		}
	}
	if strings.Contains(got, "$KEY") || strings.Contains(got, "***") {
		t.Errorf("a chave não pode sair camuflada nem como placeholder: %s", got)
	}
}

func TestCurlSemChaveNaoInventaCabecalho(t *testing.T) {
	o := &opcoes{url: "http://alvo.lab:8000"}
	got := curlComChave(o, "/rest/v1/")
	if strings.Contains(got, "apikey") {
		t.Errorf("sem chave, o comando é o teste do anônimo: %s", got)
	}
}

func TestNomeSeguroNaoEscapaDoDiretorio(t *testing.T) {
	for _, mau := range []string{"../../etc/passwd", "/etc/shadow", "a/b", ".."} {
		got := nomeSeguro(mau)
		if strings.ContainsAny(got, "/\\") || got == ".." || strings.HasPrefix(got, ".") {
			t.Errorf("nome inseguro passou: %q -> %q", mau, got)
		}
	}
	if nomeSeguro("access_logs") != "access_logs" {
		t.Errorf("nome normal não pode ser alterado: %q", nomeSeguro("access_logs"))
	}
}

func TestColetaGravaEReleSemTocarNoAlvo(t *testing.T) {
	dir := t.TempDir()
	o := &opcoes{url: "http://alvo-a.lab:8000", key: "eyJchave", out: dir}
	coletados = nil

	corpo := `[{"id":1,"cmd":"sshpass -p 'Bkp@Server#2024' ssh rhbackup@172.20.4.115"}]`
	arq := salvarColeta(o, "access_logs", corpo, 8)
	if arq == "" {
		t.Fatal("a amostra não foi gravada")
	}
	if b, err := os.ReadFile(arq); err != nil || string(b) != corpo {
		t.Fatalf("conteúdo gravado difere: %v / %q", err, string(b))
	}
	st, err := os.Stat(arq)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("dado do alvo tem de ficar 0600, veio %v", st.Mode().Perm())
	}

	gravarIndice(o)
	idx := filepath.Join(dir, "indice.json")
	b, err := os.ReadFile(idx)
	if err != nil {
		t.Fatalf("índice não foi gravado: %v", err)
	}
	s := string(b)
	if !strings.Contains(s, "access_logs") || !strings.Contains(s, "eyJchave") {
		t.Errorf("o índice tem de trazer a relação e a chave inteira: %s", s)
	}

	if err := verColeta(dir, nil); err != nil {
		t.Fatalf("-ver falhou sobre a própria coleta: %v", err)
	}
	if err := verColeta(dir, []string{"access_logs"}); err != nil {
		t.Fatalf("-ver de uma relação falhou: %v", err)
	}
	if err := verColeta(t.TempDir(), nil); err == nil {
		t.Error("diretório sem índice tem de dar erro explicativo, não silêncio")
	}
}
