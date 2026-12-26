package report

import "strings"
import "testing"

// Regressão: um ``` dentro da Evidência rompia a cerca ``` fixa, corrompendo a
// estrutura do documento Markdown. mdFence escolhe uma cerca maior que a maior
// sequência de crases do conteúdo.
func TestMdFence_CercaMaiorQueConteudo(t *testing.T) {
	out := mdFence("antes\n```\nx\n```\ndepois")
	if !strings.HasPrefix(out, "````\n") || !strings.HasSuffix(out, "\n````") {
		t.Fatalf("a cerca devia ter 4 crases (conteúdo tem 3); out=%q", out)
	}
	if !strings.Contains(out, "```\nx\n```") {
		t.Fatalf("conteúdo original devia estar intacto; out=%q", out)
	}
}

func TestMdFence_SemCrases_UsaTres(t *testing.T) {
	out := mdFence("saida simples")
	if !strings.HasPrefix(out, "```\n") || !strings.HasSuffix(out, "\n```") {
		t.Fatalf("sem crases, cerca padrão de 3; out=%q", out)
	}
}

// Regressão: título/detalhe interpolados crus deixavam HTML passar quando o
// Markdown é renderizado por um conversor permissivo.
func TestMdText_EscapaHTML(t *testing.T) {
	if got := mdText(`<img src=x onerror=alert(1)> & <b>`); got != `&lt;img src=x onerror=alert(1)&gt; &amp; &lt;b&gt;` {
		t.Fatalf("mdText não escapou HTML: %q", got)
	}
}

// mdCode escolhe um delimitador maior que a maior sequência de crases interna,
// e faz padding quando o conteúdo começa/termina com crase.
func TestMdCode_CraseInterna(t *testing.T) {
	if got := mdCode("a`b"); got != "``a`b``" {
		t.Fatalf("mdCode(a`b) = %q", got)
	}
	if got := mdCode("`x"); got != "`` `x ``" {
		t.Fatalf("mdCode(`x) = %q", got)
	}
}
