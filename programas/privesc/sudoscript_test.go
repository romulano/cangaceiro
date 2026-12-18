package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sudoCuringa = "User node may run the following commands on alvo:\n" +
	"    (ALL) NOPASSWD: /usr/bin/python3 /opt/deploy.py *\n"

func gtfoParaTeste(t *testing.T) *GTFO {
	t.Helper()
	g, err := carregarGTFO()
	if err != nil {
		t.Fatalf("carregarGTFO: %v", err)
	}
	return g
}

func acharFType(achados []Achado, ftype string) (Achado, bool) {
	for _, a := range achados {
		if a.FType == ftype {
			return a, true
		}
	}
	return Achado{}, false
}

func TestSudoComArgumentoFixoNaoSugereGTFOBinsDoInterpretador(t *testing.T) {
	achados := parseSudo(sudoCuringa, gtfoParaTeste(t))

	for _, a := range achados {
		if a.FType != "privesc-sudo" {
			continue
		}
		t.Errorf("achado GTFOBins indevido sobre regra com argumento fixo: %s (%s) cmds=%v",
			a.Title, a.Alvo, a.Cmds)
	}
	for _, a := range achados {
		for _, c := range a.Cmds {
			if strings.Contains(c, "python3 -c") {
				t.Errorf("comando que o sudoers recusa foi sugerido: %q", c)
			}
		}
	}
}

func TestSudoComCuringaViraVetorApontandoParaOScript(t *testing.T) {
	achados := parseSudo(sudoCuringa, gtfoParaTeste(t))

	a, ok := acharFType(achados, "privesc-sudo-curinga")
	if !ok {
		t.Fatalf("regra com curinga não virou achado; vieram: %v", ftypes(achados))
	}
	if a.Alvo != "/opt/deploy.py" {
		t.Errorf("Alvo devia ser o script (o -escalar age sobre ele), veio %q", a.Alvo)
	}
	if a.Sev != "crit" {
		t.Errorf("NOPASSWD + argv controlado é crit, veio %q", a.Sev)
	}
}

func TestSudoComArgumentoFixoSemCuringaNaoViraCritico(t *testing.T) {
	out := "    (ALL) NOPASSWD: /usr/bin/systemctl restart nginx\n"
	achados := parseSudo(out, gtfoParaTeste(t))

	if a, ok := acharFType(achados, "privesc-sudo-curinga"); ok {
		t.Fatalf("comando sem curinga não é vetor de argv: %+v", a)
	}
	if a, ok := acharFType(achados, "privesc-sudo-argfixo"); !ok {
		t.Errorf("comando com argumento fixo devia render achado próprio; vieram: %v", ftypes(achados))
	} else if a.Sev == "crit" {
		t.Errorf("sem curinga não há argv controlado: sev não pode ser crit")
	}
}

func TestRegraSimplesContinuaCasandoGTFOBins(t *testing.T) {
	out := "    (root) NOPASSWD: /usr/bin/find\n"
	achados := parseSudo(out, gtfoParaTeste(t))

	if _, ok := acharFType(achados, "privesc-sudo"); !ok {
		t.Fatalf("regra simples parou de casar GTFOBins; vieram: %v", ftypes(achados))
	}
}

const deployGitPython = `#!/usr/bin/env python3
import sys, os, tempfile
from git import Repo

ALLOWED_REPOS = ["https://github.com/company/frontend.git"]
DEPLOY_DIR = "/var/www/deploy"

def deploy(repo_url, branch="main", extra_opts=None):
    if repo_url not in ALLOWED_REPOS:
        if not os.path.isdir(repo_url):
            sys.exit(1)
    dest = tempfile.mkdtemp(dir=DEPLOY_DIR)
    clone_options = [f"--branch {branch}"]
    if extra_opts:
        clone_options.append(extra_opts)
    Repo.clone_from(repo_url, dest, multi_options=clone_options)
`

func escreverTemp(t *testing.T, nome, corpo string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), nome)
	if err := os.WriteFile(p, []byte(corpo), 0o644); err != nil {
		t.Fatalf("escrever %s: %v", p, err)
	}
	return p
}

func TestAnalisarScriptDetectaGitPython(t *testing.T) {
	p := escreverTemp(t, "deploy.py", deployGitPython)

	a, ok := acharFType(analisarScriptSudo(p, "sudo /usr/bin/python3 "+p), "privesc-gitpython-multioptions")
	if !ok {
		t.Fatalf("sink do GitPython não detectado em %s", p)
	}
	if a.Sev != "crit" {
		t.Errorf("sev do sink devia ser crit, veio %q", a.Sev)
	}
	if !strings.Contains(a.Detail, "--template") {
		t.Errorf("o detalhe precisa citar o bypass por --template: %q", a.Detail)
	}
	if !strings.Contains(a.Detail, "3.1.30") {
		t.Errorf("o detalhe precisa dizer a partir de que versão o --upload-pack é recusado: %q", a.Detail)
	}
	juntos := strings.Join(a.Cmds, "\n")
	if !strings.Contains(juntos, "--upload-pack") || !strings.Contains(juntos, "--template=") {
		t.Errorf("faltou um dos dois caminhos nos comandos: %v", a.Cmds)
	}
	if !strings.Contains(juntos, "commit") {
		t.Errorf("o comando precisa criar um commit, senão não há checkout e o hook não roda: %v", a.Cmds)
	}
}

func TestComandoDeEscaladaCarregaOInterpretador(t *testing.T) {
	achados := parseSudo(sudoCuringa, gtfoParaTeste(t))
	a, ok := acharFType(achados, "privesc-sudo-curinga")
	if !ok {
		t.Fatal("preparação: achado de curinga não veio")
	}
	if a.Var != "/usr/bin/python3" {
		t.Fatalf("o interpretador devia ir em Var, veio %q", a.Var)
	}
	if got := invocacaoSudo(a); got != "sudo /usr/bin/python3 /opt/deploy.py" {
		t.Fatalf("invocação errada: %q", got)
	}

	p := escreverTemp(t, "deploy.py", deployGitPython)
	sink, ok := acharFType(analisarScriptSudo(p, invocacaoSudo(a)), "privesc-gitpython-multioptions")
	if !ok {
		t.Fatal("sink não detectado")
	}
	for _, c := range sink.Cmds {
		if !strings.Contains(c, "sudo /usr/bin/python3 /opt/deploy.py") {
			t.Errorf("comando sem o interpretador — o sudoers recusaria: %q", c)
		}
	}
}

func TestSinkHerdaOInterpretadorDaRegraDeSudo(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "deploy.py")
	if err := os.WriteFile(script, []byte(deployGitPython), 0o644); err != nil {
		t.Fatal(err)
	}
	c := &coletor{}
	c.add(Achado{
		FType: "privesc-sudo-curinga", Sev: "crit",
		Alvo: script, Var: "/usr/bin/python3",
	})
	c.checarScriptsDeSudo()

	sink, ok := acharFType(c.achados, "privesc-gitpython-multioptions")
	if !ok {
		t.Fatalf("sink não veio; achados: %v", ftypes(c.achados))
	}
	if sink.Var != "/usr/bin/python3" {
		t.Fatalf("o sink precisa carregar o interpretador para o -escalar montar o argv certo, veio %q", sink.Var)
	}
}

func TestAnalisarScriptNaoCasaGitPythonSemMultiOptions(t *testing.T) {
	p := escreverTemp(t, "ok.py", "from git import Repo\nRepo.clone_from(url, dest)\n")

	if a, ok := acharFType(analisarScriptSudo(p, "sudo /usr/bin/python3 "+p), "privesc-gitpython-multioptions"); ok {
		t.Fatalf("falso positivo sem multi_options: %+v", a)
	}
}

func TestAnalisarScriptDetectaInjecaoDeShell(t *testing.T) {
	p := escreverTemp(t, "b.py", "import os, sys\nos.system('tar czf /bak.tgz ' + sys.argv[1])\n")

	a, ok := acharFType(analisarScriptSudo(p, "sudo /usr/bin/python3 "+p), "privesc-script-shell-argv")
	if !ok {
		t.Fatalf("injeção de shell com argv não detectada")
	}
	if a.Sev != "crit" {
		t.Errorf("sev devia ser crit, veio %q", a.Sev)
	}
}

func TestAnalisarScriptNaoCasaShellSemArgv(t *testing.T) {
	p := escreverTemp(t, "c.py", "import os\nos.system('systemctl restart nginx')\n")

	if a, ok := acharFType(analisarScriptSudo(p, "sudo /usr/bin/python3 "+p), "privesc-script-shell-argv"); ok {
		t.Fatalf("falso positivo sem argv: %+v", a)
	}
}

func TestAnalisarScriptDetectaDesserializacao(t *testing.T) {
	p := escreverTemp(t, "d.py", "import pickle, sys\npickle.loads(open(sys.argv[1],'rb').read())\n")

	if _, ok := acharFType(analisarScriptSudo(p, "sudo /usr/bin/python3 "+p), "privesc-script-desserializacao"); !ok {
		t.Fatalf("pickle.loads sobre arquivo do argv não detectado")
	}
}

func TestAnalisarScriptInexistenteNaoQuebra(t *testing.T) {
	if a := analisarScriptSudo("/nao/existe/xyz.py", ""); a != nil {
		t.Fatalf("script ilegível devia render nil, veio %+v", a)
	}
	if a := analisarScriptSudo("", ""); a != nil {
		t.Fatalf("caminho vazio devia render nil, veio %+v", a)
	}
}

func ftypes(as []Achado) []string {
	var out []string
	for _, a := range as {
		out = append(out, a.FType)
	}
	return out
}
