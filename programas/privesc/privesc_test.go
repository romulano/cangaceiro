package main

import (
	"strings"
	"testing"
)

func gtfoDeTeste(t *testing.T) *GTFO {
	t.Helper()
	g, err := carregarGTFO()
	if err != nil {
		t.Fatalf("catálogo embutido ilegível: %v", err)
	}
	if len(g.Bins) < 400 {
		t.Fatalf("catálogo com só %d binários — embed quebrado?", len(g.Bins))
	}
	return g
}

func TestCandidatos(t *testing.T) {
	casos := map[string][]string{
		"/usr/bin/find":       {"find"},
		"/usr/bin/python3.11": {"python3.11", "python3", "python"},
		"ruby2.7":             {"ruby2.7", "ruby2", "ruby"},
		"/bin/7z":             {"7z"},
	}
	for entrada, querido := range casos {
		got := candidatos(entrada)
		if len(got) != len(querido) {
			t.Errorf("candidatos(%q) = %v, queria %v", entrada, got, querido)
			continue
		}
		for i := range querido {
			if got[i] != querido[i] {
				t.Errorf("candidatos(%q)[%d] = %q, queria %q", entrada, i, got[i], querido[i])
			}
		}
	}
}

func TestMatchVersionado(t *testing.T) {
	g := gtfoDeTeste(t)
	if tecs := g.tecnicasSuid("/usr/bin/python3.11"); len(tecs) == 0 {
		t.Error("python3.11 não casou com nenhuma técnica suid — degradação de versão quebrada")
	}
	if tecs := g.tecnicasSuid("/usr/bin/find"); len(tecs) == 0 {
		t.Error("find sem técnica suid — dataset incompleto")
	}
	if tecs := g.tecnicasSuid("/usr/bin/awk"); len(tecs) == 0 {
		t.Error("awk (apelido de mawk) não casou — resolução de apelido quebrada")
	}
}

func TestParseSudoNopasswdGTFO(t *testing.T) {
	g := gtfoDeTeste(t)
	out := `Matching Defaults entries for user on host:
    env_reset, mail_badpass

User user may run the following commands on host:
    (root) NOPASSWD: /usr/bin/find`
	achados := parseSudo(out, g)
	if len(achados) != 1 {
		t.Fatalf("queria 1 achado, veio %d: %+v", len(achados), achados)
	}
	a := achados[0]
	if a.Sev != "crit" {
		t.Errorf("sudo NOPASSWD sobre find com técnica GTFOBins devia ser crit, veio %q", a.Sev)
	}
	if len(a.Cmds) == 0 {
		t.Error("achado de sudo+GTFOBins sem comando de escalada")
	}
}

func TestParseSudoAll(t *testing.T) {
	g := gtfoDeTeste(t)
	for _, out := range []string{
		"    (ALL : ALL) ALL",
		"    (root) NOPASSWD: ALL",
	} {
		achados := parseSudo(out, g)
		if len(achados) != 1 || achados[0].FType != "privesc-sudo-all" {
			t.Errorf("%q: queria um privesc-sudo-all, veio %+v", out, achados)
		}
	}
}

func TestParseSudoSemTecnica(t *testing.T) {
	g := gtfoDeTeste(t)
	out := "    (root) NOPASSWD: /opt/backup/run.sh"
	achados := parseSudo(out, g)
	if len(achados) != 1 || achados[0].FType != "privesc-sudo-nogtfo" {
		t.Fatalf("queria privesc-sudo-nogtfo, veio %+v", achados)
	}
	if len(achados[0].Cmds) != 0 {
		t.Error("sem técnica não deveria haver comando pronto")
	}
}

func TestParseSudoEnvKeep(t *testing.T) {
	g := gtfoDeTeste(t)
	casos := map[string][]string{
		"    env_reset, env_keep+=LD_PRELOAD, mail_badpass": {"LD_PRELOAD"},
		`    env_reset, env_keep+="LD_PRELOAD BASH_ENV"`:    {"LD_PRELOAD", "BASH_ENV"},
		"    env_keep+=PYTHONPATH, env_keep+=PERL5LIB":      {"PYTHONPATH", "PERL5LIB"},
		"    env_reset, env_keep+=EDITOR":                   nil,
	}
	for linha, querido := range casos {
		out := linha + "\n\n    (root) NOPASSWD: /usr/bin/id"
		var vars []string
		for _, a := range parseSudo(out, g) {
			if a.FType == "privesc-sudo-env" {
				vars = append(vars, a.Var)
			}
		}
		if len(vars) != len(querido) {
			t.Errorf("%q: variáveis = %v, queria %v", linha, vars, querido)
			continue
		}
		for _, q := range querido {
			achou := false
			for _, v := range vars {
				if v == q {
					achou = true
				}
			}
			if !achou {
				t.Errorf("%q: %s não virou vetor (veio %v)", linha, q, vars)
			}
		}
	}
}

func TestParseSudoEnvResetDesligado(t *testing.T) {
	g := gtfoDeTeste(t)
	out := "    !env_reset, mail_badpass\n\n    (root) NOPASSWD: /usr/bin/id"
	n := 0
	for _, a := range parseSudo(out, g) {
		if a.FType == "privesc-sudo-env" {
			n++
			if a.Sev != "crit" {
				t.Errorf("com NOPASSWD o vetor de ambiente devia ser crit, veio %q", a.Sev)
			}
		}
	}
	if n != len(varsPerigosas) {
		t.Errorf("!env_reset devia expandir para as %d variáveis conhecidas, veio %d", len(varsPerigosas), n)
	}
}

func TestParseSudoSetenv(t *testing.T) {
	g := gtfoDeTeste(t)
	out := "    (root) NOPASSWD: SETENV: /opt/run.sh"
	var envs, cmds int
	for _, a := range parseSudo(out, g) {
		switch a.FType {
		case "privesc-sudo-env":
			envs++
		case "privesc-sudo-nogtfo":
			cmds++
			if a.Alvo != "/opt/run.sh" {
				t.Errorf("caminho perdido para a tag: alvo = %q", a.Alvo)
			}
		}
	}
	if cmds != 1 {
		t.Errorf("a tag SETENV comeu o comando: %d achados de comando", cmds)
	}
	if envs == 0 {
		t.Error("SETENV não virou vetor de ambiente")
	}
}

func TestSemTagsOrdemLivre(t *testing.T) {
	casos := map[string]string{
		"NOPASSWD: SETENV: /usr/bin/find": "/usr/bin/find",
		"SETENV: NOPASSWD: /usr/bin/find": "/usr/bin/find",
		"NOEXEC: NOPASSWD: /usr/bin/find": "/usr/bin/find",
		"PASSWD: /usr/bin/find":           "/usr/bin/find",
		"/usr/bin/find":                   "/usr/bin/find",
	}
	for entrada, querido := range casos {
		if got := semTags(entrada); got != querido {
			t.Errorf("semTags(%q) = %q, queria %q", entrada, got, querido)
		}
	}
}

func TestArgvSeguroPreservaSenhaESemMutar(t *testing.T) {
	argv := []string{"-json", "-senha", "s3nh4-do-alvo", "-escalar"}
	fora := argvSeguro(argv)
	if fora[2] != "s3nh4-do-alvo" {
		t.Errorf("a senha tem de aparecer no argv registrado: %v", fora)
	}
	fora[2] = "outra"
	if argv[2] != "s3nh4-do-alvo" {
		t.Errorf("argvSeguro mexeu no argv original: %v", argv)
	}
}

func TestPrefixoSudo(t *testing.T) {
	casos := []struct {
		nome    string
		c       *coletor
		querido string
	}{
		{"sem senha", &coletor{}, "sudo -n"},
		{"senha não validada", &coletor{senha: "x"}, "sudo -n"},
		{"askpass", &coletor{senha: "x", modoSenha: true, askpass: "/tmp/.a"}, "sudo -A"},
		{"stdin", &coletor{senha: "x", modoSenha: true}, "sudo -S"},
	}
	for _, k := range casos {
		if got := strings.Join(prefixoSudo(k.c), " "); got != k.querido {
			t.Errorf("%s: prefixo = %q, queria %q", k.nome, got, k.querido)
		}
	}
	if entradaSudo(&coletor{senha: "x", modoSenha: true, askpass: "/tmp/.a"}) != "" {
		t.Error("modo askpass não deveria ocupar o stdin")
	}
	if entradaSudo(&coletor{senha: "x", modoSenha: true}) != "x\n" {
		t.Error("modo -S precisa da senha na primeira linha do stdin")
	}
}
