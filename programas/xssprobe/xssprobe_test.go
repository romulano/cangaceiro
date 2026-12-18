package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func refletir(molde, comoVoltou string) (string, int, sonda) {
	s := sonda{Ini: "zaaaaaaa", Fim: "qbbbbbbb"}
	corpo := strings.Replace(molde, "%s", s.Ini+comoVoltou+s.Fim, 1)
	return corpo, strings.Index(corpo, s.Ini), s
}

const escapado = `&#39;&#34;&lt;&gt;&#x2F; `

const vivo = `'"<>/ `

func TestClassificarReconheceOsContextos(t *testing.T) {
	casos := []struct {
		nome, molde, tipo string
		aspas             byte
		tag, attr         string
	}{
		{"corpo do html", `<html><p>você buscou: %s</p></html>`, "html", 0, "", ""},
		{"atributo com aspas duplas", `<input type=text value="%s" name=q>`, "atributo", '"', "input", "value"},
		{"atributo com aspas simples", `<input value='%s'>`, "atributo", '\'', "input", "value"},
		{"atributo sem aspas", `<input value=%s>`, "atributo", 0, "input", "value"},
		{"string de javascript", `<script>var q = "%s";</script>`, "script", '"', "", ""},
		{"código em javascript", `<script>var n = %s;</script>`, "script", 0, "", ""},
		{"comentário", `<html><!-- debug: %s --></html>`, "comentario", 0, "", ""},
		{"href no começo", `<a href="%s">voltar</a>`, "uri", '"', "a", "href"},
	}
	for _, c := range casos {
		corpo, pos, _ := refletir(c.molde, escapado)
		got := classificar(corpo, pos)
		if got.Tipo != c.tipo {
			t.Errorf("%s: tipo = %q, queria %q", c.nome, got.Tipo, c.tipo)
		}
		if got.Aspas != c.aspas {
			t.Errorf("%s: aspas = %q, queria %q", c.nome, got.Aspas, c.aspas)
		}
		if c.tag != "" && got.Tag != c.tag {
			t.Errorf("%s: tag = %q, queria %q", c.nome, got.Tag, c.tag)
		}
		if c.attr != "" && got.Attr != c.attr {
			t.Errorf("%s: attr = %q, queria %q", c.nome, got.Attr, c.attr)
		}
	}
}

func TestHrefNoMeioNaoEURI(t *testing.T) {
	corpo, pos, _ := refletir(`<a href="/busca?pag=2&q=%s">próxima</a>`, escapado)
	if c := classificar(corpo, pos); c.Tipo != "atributo" {
		t.Errorf("tipo = %q; valor no MEIO de um href é atributo comum, não URI", c.Tipo)
	}
}

func TestScriptFechadoNaoContaminaOResto(t *testing.T) {
	corpo, pos, _ := refletir(`<script>var a=1;</script><p>%s</p>`, escapado)
	if c := classificar(corpo, pos); c.Tipo != "html" {
		t.Errorf("tipo = %q, queria html — o <script> já tinha fechado", c.Tipo)
	}
}

func TestSobreviventesNaoRoubaCaracteresDaPagina(t *testing.T) {
	corpo, pos, s := refletir(`<html><p>%s</p></html>`, escapado)
	vivos, mediu := sobreviventes(corpo, pos, s.Ini, s.Fim)
	if !mediu {
		t.Fatal("não conseguiu medir uma reflexão completa")
	}
	if strings.ContainsAny(vivos, `'"<>`) {
		t.Errorf("vivos = %q numa resposta escapada — o `</p>` da página foi contado", vivos)
	}
}

func TestSobreviventesLeARegua(t *testing.T) {
	corpo, pos, s := refletir(`<input value="%s">`, vivo)
	vivos, mediu := sobreviventes(corpo, pos, s.Ini, s.Fim)
	if !mediu {
		t.Fatal("não conseguiu medir")
	}
	for _, c := range vivo {
		if !strings.ContainsRune(vivos, c) {
			t.Errorf("o metacaractere %q não foi visto em %q", c, vivos)
		}
	}
}

func TestSobreviventesRecusaReflexaoTruncada(t *testing.T) {
	s := sonda{Ini: "zaaaaaaa", Fim: "qbbbbbbb"}
	corpo := `<p>` + s.Ini + `'"</p><div class="x"></div>`
	if _, mediu := sobreviventes(corpo, strings.Index(corpo, s.Ini), s.Ini, s.Fim); mediu {
		t.Error("mediu uma reflexão truncada — a lista viria do HTML da página")
	}
}

func TestAspasSimplesNaoServeEmAtributoComAspasDuplas(t *testing.T) {
	c := contexto{Tipo: "atributo", Aspas: '"', Tag: "input", Attr: "value"}
	if ok, _, _ := explorabilidade(c, `'`, "zx"); ok {
		t.Error("um ' vivo dentro de value=\"…\" foi tratado como XSS")
	}
	if ok, _, poc := explorabilidade(c, `'"`, "zx"); !ok || !strings.Contains(poc, "onfocus") {
		t.Errorf("a aspas dupla viva não foi reconhecida: ok=%v poc=%q", ok, poc)
	}
}

func TestCorpoDoHTMLPrecisaDeMenorEMaior(t *testing.T) {
	c := contexto{Tipo: "html"}
	if ok, _, _ := explorabilidade(c, `'"`, "zx"); ok {
		t.Error("aspas no corpo do HTML não abrem tag nenhuma, e viraram achado")
	}
	if ok, _, poc := explorabilidade(c, `<>`, "zx"); !ok || !strings.Contains(poc, "<svg") {
		t.Errorf("`<` e `>` vivos no corpo do HTML não foram reconhecidos: ok=%v", ok)
	}
}

func TestURIExecutaSemMetacaractere(t *testing.T) {
	c := contexto{Tipo: "uri", Aspas: '"', Tag: "a", Attr: "href"}
	ok, _, poc := explorabilidade(c, "", "zx")
	if !ok || !strings.HasPrefix(poc, "javascript:") {
		t.Errorf("href com valor controlado no início não foi reconhecido: ok=%v poc=%q", ok, poc)
	}
}

func TestFechamentoDeScriptDeDentroDaString(t *testing.T) {
	c := contexto{Tipo: "script", Aspas: '"'}
	if ok, _, _ := explorabilidade(c, `'`, "zx"); ok {
		t.Error("aspas simples viva numa string delimitada por aspas duplas virou achado")
	}
	ok, _, poc := explorabilidade(c, `</>`, "zx")
	if !ok || !strings.Contains(poc, "</script>") {
		t.Errorf("`</script>` de dentro da string não foi reconhecido: ok=%v poc=%q", ok, poc)
	}
}

func TestCodigoForaDeStringSempreExecuta(t *testing.T) {
	c := contexto{Tipo: "script", Aspas: 0}
	if ok, _, _ := explorabilidade(c, "", "zx"); !ok {
		t.Error("valor caindo como código dentro de <script> não foi reconhecido")
	}
}

func TestAnalisarJSExigeFonteESinkNaMesmaLinha(t *testing.T) {
	js := `
var t = document.title;
el.innerHTML = t;
document.getElementById('x').innerHTML = location.hash.slice(1);
`
	got := analisarJS("app.js", js)
	if len(got) != 1 {
		t.Fatalf("achou %d par(es), queria 1: %+v", len(got), got)
	}
	if got[0].Fonte != "location.hash" || got[0].Sink != "innerHTML" {
		t.Errorf("par errado: %+v", got[0])
	}
	if got[0].Linha != 4 {
		t.Errorf("linha = %d, queria 4", got[0].Linha)
	}
}

func TestFonteESinkEmLinhasSeparadasNaoContam(t *testing.T) {
	js := "var h = location.hash;\n// ...\nfoo.innerHTML = seguro;\n"
	if got := analisarJS("app.js", js); len(got) != 0 {
		t.Errorf("fonte e sink em linhas diferentes viraram achado: %+v", got)
	}
}

func TestBundleMinificadoEPuladoEContado(t *testing.T) {
	longa := "var x=" + strings.Repeat("a", 4100) + ";location.hash;el.innerHTML=1;"
	if got := analisarJS("bundle.js", longa); len(got) != 0 {
		t.Errorf("linha minificada foi analisada: %+v", got)
	}
	if n := linhasMinificadas(longa); n != 1 {
		t.Errorf("linhasMinificadas = %d, queria 1", n)
	}
}

func TestScriptsInlineEExternos(t *testing.T) {
	html := `<html><head>
<script src="/static/app.js"></script>
<script>var a = location.hash;</script>
<script type="module" src='https://cdn/x.js'></script>
</head></html>`
	if got := scriptsInline(html); len(got) != 1 || !strings.Contains(got[0], "location.hash") {
		t.Errorf("scripts inline errados: %q", got)
	}
	ext := scriptsExternos(html)
	if len(ext) != 2 || ext[0] != "/static/app.js" || ext[1] != "https://cdn/x.js" {
		t.Errorf("scripts externos errados: %q", ext)
	}
}

func TestFluxoContraAlvoQueEscapa(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		q = strings.NewReplacer("<", "&lt;", ">", "&gt;", `"`, "&#34;", "'", "&#39;").Replace(q)
		io.WriteString(w, `<html><p>busca: `+q+`</p><input value="`+q+`"></html>`)
	}))
	defer srv.Close()

	p, _ := novoPedido(srv.URL+"/?q=teste", "", "", nil, "")
	pontos, _ := p.Resolver([]string{"query:q"})
	o := opcoes{url: srv.URL, maxCorpo: 1 << 20}
	for _, r := range testarPonto(context.Background(), srv.Client(), p, pontos[0], o, novoLimitador(0)) {
		if r.Explora {
			t.Errorf("falso positivo num alvo que escapa: %+v", r)
		}
	}
}

func TestFluxoContraAlvoVulneravel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		io.WriteString(w, `<html><input type="text" value="`+q+`" name="q"></html>`)
	}))
	defer srv.Close()

	p, _ := novoPedido(srv.URL+"/?q=teste", "", "", nil, "")
	pontos, _ := p.Resolver([]string{"query:q"})
	o := opcoes{url: srv.URL, maxCorpo: 1 << 20}
	rs := testarPonto(context.Background(), srv.Client(), p, pontos[0], o, novoLimitador(0))
	achou := false
	for _, r := range rs {
		if !r.Explora {
			continue
		}
		achou = true
		if r.Ctx.Tipo != "atributo" || r.Ctx.Aspas != '"' || r.Ctx.Attr != "value" {
			t.Errorf("contexto errado: %+v", r.Ctx)
		}
		if !strings.Contains(r.PoC, "onfocus") {
			t.Errorf("PoC não serve para este contexto (input é focável, esperava onfocus): %q", r.PoC)
		}
	}
	if !achou {
		t.Errorf("XSS não foi detectado num alvo que o tem: %+v", rs)
	}
}

func TestLeTodasAsReflexoesNaoSoAPrimeira(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		seg := strings.NewReplacer("<", "&lt;", ">", "&gt;", `"`, "&#34;", "'", "&#39;").Replace(q)
		io.WriteString(w, `<html><title>`+seg+`</title><p>`+seg+`</p><input value="`+q+`"></html>`)
	}))
	defer srv.Close()

	p, _ := novoPedido(srv.URL+"/?q=teste", "", "", nil, "")
	pontos, _ := p.Resolver([]string{"query:q"})
	o := opcoes{url: srv.URL, maxCorpo: 1 << 20}
	achou := false
	for _, r := range testarPonto(context.Background(), srv.Client(), p, pontos[0], o, novoLimitador(0)) {
		if r.Explora && r.Ctx.Attr == "value" {
			achou = true
		}
	}
	if !achou {
		t.Error("a reflexão explorável, que não era a primeira da página, passou batido")
	}
}

func TestTemplateLiteralUsaDollarChaves(t *testing.T) {
	corpo, pos, _ := refletir("<script>var s = `oi ${%s}`;</script>", vivo)
	c := classificar(corpo, pos)
	if c.Tipo != "script" || c.Aspas != '`' {
		t.Fatalf("template literal não reconhecido: %+v", c)
	}
	ok, _, poc := explorabilidade(c, vivo, "zx")
	if !ok || !strings.Contains(poc, "${alert(") {
		t.Errorf("PoC de template literal deveria usar ${alert(...)}: ok=%v poc=%q", ok, poc)
	}
}
