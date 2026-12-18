package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFlagRepetidaNaoSeparaPorVirgula(t *testing.T) {
	var l listaFlag
	accept := "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
	l.Set(accept)
	l.Set("Accept-Language: pt-BR,pt;q=0.7")
	if len(l) != 2 {
		t.Fatalf("virou %d header(s), queria 2: %v", len(l), l)
	}
	if l[0] != accept {
		t.Errorf("o header foi alterado: %q", l[0])
	}
	if _, err := novoPedido("http://alvo.lab/?a=1", "", "", l, ""); err != nil {
		t.Errorf("header com vírgula recusado: %v", err)
	}
}

func TestInjSeparaPorVirgula(t *testing.T) {
	var l listaCSV
	l.Set("query:a,query:b")
	if len(l) != 2 || l[0] != "query:a" || l[1] != "query:b" {
		t.Errorf("separação errada: %v", l)
	}
}

func escrever(t *testing.T, nome, conteudo string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), nome)
	if err := os.WriteFile(p, []byte(conteudo), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLerWordlistsIgnoraComentarioEDeduplica(t *testing.T) {
	p := escrever(t, "lfi.txt", "# comentário\n/etc/passwd\n\n/etc/shadow\n/etc/passwd\n")
	got, err := lerWordlists([]string{p})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("veio %v, queria 2 entradas sem repetição", got)
	}
}

func TestWordlistAusenteEErro(t *testing.T) {
	if _, err := lerWordlists([]string{"/nao/existe/lista.txt"}); err == nil {
		t.Fatal("wordlist inexistente foi aceita em silêncio")
	}
	vazia := escrever(t, "vazia.txt", "# só comentário\n\n")
	if _, err := lerWordlists([]string{vazia}); err == nil {
		t.Fatal("wordlist sem entrada aproveitável foi aceita")
	}
}

func TestPayloadsDeWordlistVariamSoOAbsoluto(t *testing.T) {
	ps := payloadsDeWordlist([]string{"/etc/passwd", "../../etc/passwd", "%00/etc/passwd"}, 4)
	var valores []string
	for _, p := range ps {
		valores = append(valores, p.Valor)
		if !p.DaLista {
			t.Errorf("payload de wordlist sem a marca DaLista: %q", p.Valor)
		}
	}
	junto := strings.Join(valores, "|")
	if !strings.Contains(junto, "../../../../etc/passwd") {
		t.Errorf("faltou a variante com travessia do caminho absoluto: %v", valores)
	}
	exatos := map[string]int{}
	for _, v := range valores {
		exatos[v]++
	}
	if exatos["../../etc/passwd"] != 1 || exatos["%00/etc/passwd"] != 1 {
		t.Errorf("entrada que já tem travessia foi prefixada de novo: %v", valores)
	}
	if len(ps) != 4 {
		t.Errorf("veio %d payload(s), queria 4: %v", len(ps), valores)
	}
}

func TestProvaPorNomeDeArquivo(t *testing.T) {
	casos := map[string]string{
		"/etc/passwd":                 "root:x:",
		"../../etc/shadow":            "root:",
		"/root/.ssh/id_rsa":           "PRIVATE KEY",
		"C:\\Windows\\win.ini":        "for 16-bit app support",
		"/var/www/html/wp-config.php": "DB_PASSWORD",
		"/etc/qualquer-coisa":         "",
	}
	for caminho, quero := range casos {
		if got := provaDe(caminho); got != quero {
			t.Errorf("provaDe(%q) = %q, queria %q", caminho, got, quero)
		}
	}
}

func TestOraculoSoAcusaDiferencaQueImporta(t *testing.T) {
	base := oraculo{Status: 200, Tamanho: 1000, Valido: true}
	if dif, _ := base.difere(200, 1010, ""); dif {
		t.Error("10 bytes de diferença em 1000 acusou — é ruído de timestamp")
	}
	if dif, _ := base.difere(200, 1600, ""); !dif {
		t.Error("600 bytes de diferença não acusou")
	}
	if dif, _ := base.difere(500, 1000, ""); !dif {
		t.Error("status diferente não acusou")
	}
	if dif, _ := (oraculo{}).difere(200, 99999, ""); dif {
		t.Error("oráculo inválido produziu candidata")
	}
}
