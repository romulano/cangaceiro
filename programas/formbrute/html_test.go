package main

import (
	"net/url"
	"testing"
)

const paginaLogin = `<!doctype html>
<html><head><title>  Painel   Interno </title>
<script>if (a < b && c > d) { document.write("<form><input name=falso></form>"); }</script>
</head><body>
<!-- <form action="/comentado"><input type="password" name="ignorar"></form> -->
<form action="/entrar" method="POST">
  <input type="hidden" name="csrf_token" value="abc123">
  <input type="text" name="usuario" placeholder="usuário">
  <input type="password" name="senha">
  <input type="checkbox" name="lembrar" value="1" checked>
  <input type="checkbox" name="termos" value="1">
  <input type="text" name="captcha" value="" disabled>
  <button type="submit" name="acao" value="entrar">Entrar</button>
</form>
<p>Dúvidas: suporte@alvo.lab</p>
</body></html>`

func TestExtrairFormDeLogin(t *testing.T) {
	f := melhorForm(extrairForms(paginaLogin))
	if f == nil {
		t.Fatal("nenhum formulário de login encontrado")
	}
	if f.Action != "/entrar" || f.Metodo != "POST" {
		t.Fatalf("action/metodo errados: %q %q", f.Action, f.Metodo)
	}
	if f.NomeUsuario() != "usuario" || f.NomeSenha() != "senha" {
		t.Fatalf("campos errados: usuario=%q senha=%q", f.NomeUsuario(), f.NomeSenha())
	}
	if oc := f.Ocultos(); len(oc) != 1 || oc[0].Nome != "csrf_token" || oc[0].Valor != "abc123" {
		t.Fatalf("hidden não capturado: %+v", oc)
	}
	for _, ff := range extrairForms(paginaLogin) {
		if ff.Action == "/comentado" {
			t.Fatal("formulário dentro de comentário foi extraído")
		}
		for _, c := range ff.Campos {
			if c.Nome == "falso" {
				t.Fatal("conteúdo de <script> virou campo")
			}
		}
	}
	if got := titulo(paginaLogin); got != "Painel Interno" {
		t.Fatalf("titulo=%q", got)
	}
	if e := emailsDe(paginaLogin); len(e) != 1 || e[0] != "suporte@alvo.lab" {
		t.Fatalf("emails=%v", e)
	}
}

func TestMontarValoresReproduzOFormulario(t *testing.T) {
	f := melhorForm(extrairForms(paginaLogin))
	v := montarValores(f, tentativa{"admin", "p@ss"})
	esperado := url.Values{
		"csrf_token": {"abc123"},
		"usuario":    {"admin"},
		"senha":      {"p@ss"},
		"lembrar":    {"1"},
		"acao":       {"entrar"},
	}
	if v.Encode() != esperado.Encode() {
		t.Fatalf("corpo montado:\n  %s\nesperado:\n  %s", v.Encode(), esperado.Encode())
	}
}

func TestUsuarioPreSetado(t *testing.T) {
	doc := `<form method=post><input name=login value="magnus" readonly>
	        <input type=password name=pwd></form>`
	f := melhorForm(extrairForms(doc))
	if f == nil || f.UsuarioPreSetado() != "magnus" {
		t.Fatalf("usuário pré-setado não detectado: %+v", f)
	}
}

func TestUsuarioPorPosicaoQuandoONomeNaoAjuda(t *testing.T) {
	doc := `<form method=post><input type=text name=zzz><input type=password name=qqq></form>`
	f := melhorForm(extrairForms(doc))
	if f == nil || f.NomeUsuario() != "zzz" || f.NomeSenha() != "qqq" {
		t.Fatalf("classificação por posição falhou: %+v", f)
	}
}

func TestFormularioSemSenhaNaoEhLogin(t *testing.T) {
	doc := `<form action="/busca"><input type=text name=q><input type=submit></form>`
	if f := melhorForm(extrairForms(doc)); f != nil {
		t.Fatalf("formulário de busca virou login: %+v", f)
	}
}

func TestInputsSoltosViramFormularioSolto(t *testing.T) {
	doc := `<div id=app><input id=email type=email><input id=pass type=password>
	        <button onclick="login()">ok</button></div>`
	f := melhorForm(extrairForms(doc))
	if f == nil || !f.Solto || f.NomeSenha() != "pass" || f.NomeUsuario() != "email" {
		t.Fatalf("inputs soltos não classificados: %+v", f)
	}
}

func TestEndpointsAuthDeBundle(t *testing.T) {
	js := `const API="/api/v2/login";fetch(API);import "/static/auth.css";fetch('/api/session/refresh')`
	eps := endpointsAuth(js)
	achou := map[string]bool{}
	for _, e := range eps {
		achou[e] = true
	}
	if !achou["/api/v2/login"] || !achou["/api/session/refresh"] {
		t.Fatalf("endpoints=%v", eps)
	}
	if achou["/static/auth.css"] {
		t.Fatal("css entrou como endpoint de autenticação")
	}
}

func TestDerivadasDeEmail(t *testing.T) {
	d := derivadasDe("admin@alvo.lab")
	if len(d) == 0 || d[0] != "admin" {
		t.Fatalf("derivadas de e-mail deveriam usar a parte local: %v", d)
	}
}
