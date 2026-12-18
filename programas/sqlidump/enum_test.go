package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestJSONTextoEhOContratoDaTela(t *testing.T) {
	td := &tabelaDump{
		db:  "main",
		tab: "users",
		cols: []coluna{
			{nome: "id", tipo: "INTEGER"},
			{nome: "email", tipo: "TEXT"},
			{nome: "apelido", tipo: "TEXT"},
			{nome: "obs", tipo: "TEXT"},
		},
		linhas: [][]string{
			{"1", "admin@local.com", marcaNulo, `aspas "duplas" e \barra`},
			{"2", "b@x.com", "bê", "ok"},
		},
		total: 2,
	}

	saida := td.jsonTexto()

	var objs []map[string]any
	if err := json.Unmarshal([]byte(saida), &objs); err != nil {
		t.Fatalf("não é JSON válido: %v\n%s", err, saida)
	}
	if len(objs) != 2 {
		t.Fatalf("esperava 2 objetos, veio %d", len(objs))
	}

	if objs[0]["apelido"] != nil {
		t.Errorf("NULL virou %#v em vez de null", objs[0]["apelido"])
	}
	if strings.Contains(saida, marcaNulo) {
		t.Errorf("a marca interna de nulo vazou para o JSON:\n%s", saida)
	}

	if want := `aspas "duplas" e \barra`; objs[0]["obs"] != want {
		t.Errorf("escape errado:\n  veio %#v\n  quero %q", objs[0]["obs"], want)
	}

	primeira := saida[strings.Index(saida, "{"):]
	for _, campo := range []string{"id", "email", "apelido", "obs"} {
		if !strings.Contains(primeira, `"`+campo+`"`) {
			t.Fatalf("coluna %q sumiu do JSON", campo)
		}
	}
	if !(strings.Index(primeira, `"id"`) < strings.Index(primeira, `"email"`) &&
		strings.Index(primeira, `"email"`) < strings.Index(primeira, `"apelido"`) &&
		strings.Index(primeira, `"apelido"`) < strings.Index(primeira, `"obs"`)) {
		t.Errorf("colunas fora da ordem da tabela:\n%s", primeira)
	}
}

func TestPreviewCortadoAindaDeixaSinalDeCorte(t *testing.T) {
	td := &tabelaDump{cols: []coluna{{nome: "a"}, {nome: "b"}}}
	for i := 0; i < 50; i++ {
		td.linhas = append(td.linhas, []string{"valor-longo-o-suficiente", "outro-valor"})
	}
	td.total = 50

	corte := clip(td.jsonTexto(), 300)
	restou := corte[strings.LastIndex(corte, "}")+1:]
	if !strings.Contains(restou, "{") {
		t.Errorf("corte não deixou o sinal que a tela procura:\n...%s", corte[len(corte)-80:])
	}
}

func TestClipNaoQuebraUTF8(t *testing.T) {
	s := "aç"
	if got := clip(s, 2); got != "a" {
		t.Errorf("clip deixou rune partida: %q (% x)", got, got)
	}
	if got := clip("abc", 10); got != "abc" {
		t.Errorf("clip mexeu numa string que cabia: %q", got)
	}
}

func TestPartesLinhaAcusaColunaAmbigua(t *testing.T) {
	if _, ok := partesLinha("a"+sepColuna+"b", 2); !ok {
		t.Errorf("linha bem formada foi recusada")
	}
	if _, ok := partesLinha("a"+sepColuna+"b"+sepColuna+"c", 2); ok {
		t.Errorf("linha com separador a mais passou como boa")
	}
}
