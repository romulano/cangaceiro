package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEscolherLevaWordlistsAntesDasAcoes(t *testing.T) {
	a := analistaComResposta(t, `{
	  "acoes": [],
	  "wordlists": [
	    {"nome": "Rotas-Bundle", "palavras": ["api/v2/export", " ", "admin/backup"], "porque": "rotas do main.js"},
	    {"nome": "../fora", "palavras": ["x"], "porque": "nome ruim"},
	    {"nome": "sem-motivo", "palavras": ["x"]}
	  ],
	  "trocar_wordlist": [
	    {"ferramenta": "dirfuzz", "listas": ["ia:rotas-bundle", "seclists:Discovery/Web-Content/api/api-endpoints.txt"], "porque": "é API"},
	    {"ferramenta": "portscan", "listas": ["ia:x"], "porque": "não é trocável"},
	    {"ferramenta": "vhostfuzz", "listas": ["/etc/passwd"], "porque": "caminho cru"},
	    {"ferramenta": "hashcrack", "modo": "apagar", "listas": ["ia:x"], "porque": "modo ruim"}
	  ]
	}`)
	var buf strings.Builder
	a.saida = NovaSaida(true)
	a.saida.w = &buf
	e, err := a.Escolher(context.Background(), "{}", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Wordlists) != 1 || e.Wordlists[0].Nome != "rotas-bundle" || len(e.Wordlists[0].Palavras) != 2 {
		t.Errorf("só a lista boa devia passar, normalizada: %+v", e.Wordlists)
	}
	if len(e.Trocas) != 1 || e.Trocas[0].Ferramenta != "dirfuzz" || e.Trocas[0].Modo != "substituir" {
		t.Errorf("só a troca boa devia passar, com modo padrão: %+v", e.Trocas)
	}
	out := buf.String()
	iw, it := strings.Index(out, `"kind":"wordlist"`), strings.Index(out, `"kind":"troca_wordlist"`)
	if iw < 0 || it < 0 || iw > it {
		t.Errorf("a saída devia ter wordlist e depois troca_wordlist: %s", out)
	}
}

func TestTrilhosConferemReferenciaDeLista(t *testing.T) {
	tr := trilhosDeTeste(t)
	if _, motivo := tr.Conferir("dirfuzz", []string{"-u", "http://x/FUZZ", "-w", "seclists:../../etc/passwd"}); motivo == "" {
		t.Error("seclists: com .. devia ser recusado")
	}
	if _, motivo := tr.Conferir("dirfuzz", []string{"-u", "http://x/FUZZ", "-w", "ia:Nome Ruim"}); motivo == "" {
		t.Error("ia: com nome inválido devia ser recusado")
	}
	if _, motivo := tr.Conferir("dirfuzz", []string{"-u", "http://x/FUZZ", "-w", "seclists:Discovery/Web-Content/common.txt", "-w", "ia:rotas"}); motivo != "" {
		t.Errorf("referências boas deviam passar: %s", motivo)
	}
}

func TestPromptsEnsinamAWordlist(t *testing.T) {
	a := analistaDeTeste(t)
	p := a.promptEscolher("{}", "")
	for _, trecho := range []string{"trocar_wordlist", `"wordlists"`, "seclists:", "ia:<nome>", "acrescentar", "hashcrack"} {
		if !strings.Contains(p, trecho) {
			t.Errorf("o prompt do escolher devia dizer %q", trecho)
		}
	}
	if !strings.Contains(papelDoGate[GateDespacho], "TROCAR A WORDLIST") {
		t.Error("o G1 devia saber que reescrever inclui trocar a lista")
	}
}

func TestObservadorEnfileiraListaAntesDaAcao(t *testing.T) {
	dir := t.TempDir()
	fila := filepath.Join(dir, "ia-fila.ndjson")
	o := &Observador{saida: NovaSaida(false), fila: fila}
	o.enfileirarWordlists([]Wordlist{{Nome: "x", Palavras: []string{"a"}, Porque: "p"}},
		[]TrocaWordlist{{Ferramenta: "dirfuzz", Listas: []string{"ia:x"}, Modo: "substituir", Porque: "p"}})
	o.enfileirarAcoes([]Acao{{Ferramenta: "dirfuzz", Args: []string{"-w", "ia:x"}, Porque: "p"}})
	b, err := os.ReadFile(fila)
	if err != nil {
		t.Fatal(err)
	}
	linhas := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(linhas) != 3 || !strings.Contains(linhas[0], `"wordlist":`) ||
		!strings.Contains(linhas[1], `"trocar_wordlist":`) || !strings.Contains(linhas[2], `"ferramenta":"dirfuzz"`) {
		t.Errorf("ordem errada na fila:\n%s", b)
	}
}
