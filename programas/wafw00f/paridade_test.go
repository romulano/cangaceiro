package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var dirW00f = os.Getenv("WAFW00F_FONTE")

func fonteDisponivel(t *testing.T) string {
	t.Helper()
	if dirW00f == "" {
		t.Skip("defina WAFW00F_FONTE=<raiz do repo wafw00f> para a conferência contra o original")
	}
	if _, err := os.Stat(filepath.Join(dirW00f, "wafw00f", "plugins")); err != nil {
		t.Skipf("WAFW00F_FONTE=%s não parece ser o repositório: %v", dirW00f, err)
	}
	return dirW00f
}

func TestCatalogoNaoEstaVazio(t *testing.T) {
	if len(Deteccoes) < 150 {
		t.Fatalf("só %d detecções — o WAFW00F tem mais de 150; o gerador falhou?", len(Deteccoes))
	}
	vistos := map[string]bool{}
	for _, d := range Deteccoes {
		if d.Nome == "" {
			t.Error("detecção sem nome")
		}
		if d.Testa == nil {
			t.Errorf("%s sem função de teste", d.Nome)
		}
		if vistos[d.Nome] {
			t.Errorf("%s aparece duas vezes: a ordem de prioridade tem duplicata", d.Nome)
		}
		vistos[d.Nome] = true
	}
}

func TestMesmosWAFsNaMesmaOrdem(t *testing.T) {
	raiz := fonteDisponivel(t)
	saida, err := exec.Command("python3", "-c", `
import ast, glob, json, os, sys
raiz = sys.argv[1]
prio = ast.literal_eval(ast.parse(
    open(os.path.join(raiz,'wafw00f','wafprio.py'), encoding='utf-8').read()).body[-1].value)
nomes = []
for p in sorted(glob.glob(os.path.join(raiz,'wafw00f','plugins','*.py'))):
    if p.endswith('__init__.py'): continue
    for s in ast.parse(open(p, encoding='utf-8').read()).body:
        if isinstance(s, ast.Assign) and getattr(s.targets[0],'id',None) == 'NAME':
            nomes.append(s.value.value)
ordem = prio + [n for n in nomes if n not in prio]
print(json.dumps(ordem))
`, raiz).Output()
	if err != nil {
		t.Fatalf("não consegui ler a ordem do original: %v", err)
	}
	var ordem []string
	if err := json.Unmarshal(saida, &ordem); err != nil {
		t.Fatal(err)
	}
	if len(ordem) != len(Deteccoes) {
		t.Fatalf("o original tem %d WAFs e a porta tem %d", len(ordem), len(Deteccoes))
	}
	for i := range ordem {
		if ordem[i] != Deteccoes[i].Nome {
			t.Fatalf("divergência na posição %d: original %q, porta %q",
				i, ordem[i], Deteccoes[i].Nome)
		}
	}
}

func TestMesmasRegras(t *testing.T) {
	raiz := fonteDisponivel(t)
	gerado, err := exec.Command("python3", "gerar.py", raiz).Output()
	if err != nil {
		t.Fatalf("gerar.py falhou: %v", err)
	}
	atual, err := os.ReadFile("assinaturas.go")
	if err != nil {
		t.Fatal(err)
	}
	fmtar := func(b []byte) string {
		c := exec.Command("gofmt")
		c.Stdin = strings.NewReader(string(b))
		out, err := c.Output()
		if err != nil {
			t.Fatalf("gofmt: %v", err)
		}
		return string(out)
	}
	if fmtar(gerado) != fmtar(atual) {
		t.Error("assinaturas.go está fora de sincronia com os plugins do WAFW00F.\n" +
			"Regere: python3 gerar.py $WAFW00F_FONTE > assinaturas.go && gofmt -w assinaturas.go")
	}
}

func TestVereditoIgualAoOriginal(t *testing.T) {
	raiz := fonteDisponivel(t)

	casos, err := montarCasos(t, raiz)
	if err != nil {
		t.Fatalf("não consegui montar os casos: %v", err)
	}
	if len(casos) < 150 {
		t.Fatalf("só %d casos sintéticos — esperava um por plugin", len(casos))
	}

	divergencias := 0
	for _, c := range casos {
		s := sondaDe(c)
		var goDetectou []string
		for _, d := range Deteccoes {
			if d.Testa(s) {
				goDetectou = append(goDetectou, d.Nome)
			}
		}
		if !mesmosNomes(goDetectou, c.Esperado) {
			divergencias++
			if divergencias <= 5 {
				t.Errorf("caso %q:\n  original: %v\n  porta   : %v", c.Nome, c.Esperado, goDetectou)
			}
		}
	}
	if divergencias > 0 {
		t.Fatalf("%d de %d casos divergiram", divergencias, len(casos))
	}
	t.Logf("%d casos sintéticos, veredito idêntico ao WAFW00F em todos", len(casos))
}

type casoParidade struct {
	Nome     string            `json:"nome"`
	Normal   respostaSintetica `json:"normal"`
	Ataque   respostaSintetica `json:"ataque"`
	Esperado []string          `json:"esperado"`
}

type respostaSintetica struct {
	Status  int                 `json:"status"`
	Razao   string              `json:"razao"`
	Headers map[string][]string `json:"headers"`
	Corpo   string              `json:"corpo"`
}

func sondaDe(c casoParidade) *Sonda {
	conv := func(r respostaSintetica) *Resposta {
		h := http.Header{}
		for k, vs := range r.Headers {
			for _, v := range vs {
				h.Add(k, v)
			}
		}
		return &Resposta{Status: r.Status, Razao: r.Razao, Header: h, Corpo: r.Corpo}
	}
	s := NovaSonda("https://exemplo.invalido/")
	s.Normal, s.Ataque = conv(c.Normal), conv(c.Ataque)
	return s
}

func mesmosNomes(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[string]int{}
	for _, x := range a {
		m[x]++
	}
	for _, x := range b {
		m[x]--
	}
	for _, v := range m {
		if v != 0 {
			return false
		}
	}
	return true
}

func montarCasos(t *testing.T, raiz string) ([]casoParidade, error) {
	t.Helper()
	cmd := exec.Command("python3", "casos.py", raiz)
	var errBuf strings.Builder
	cmd.Stderr = &errBuf
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%v: %s", err, errBuf.String())
	}
	var casos []casoParidade
	if err := json.Unmarshal(out, &casos); err != nil {
		return nil, err
	}
	return casos, nil
}
