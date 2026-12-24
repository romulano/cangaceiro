package main

import "testing"

const htmlComToken = `
<html><body>
<form action="/conta/email" method="POST">
  <input type="hidden" name="_token" value="abc123">
  <input type="email" name="email" value="x@y.z">
  <input type="submit" value="Salvar">
</form>
</body></html>`

const htmlSemToken = `
<form action="/transfer" method='post'>
  <input name=valor value=100>
  <input name="para" value="conta2">
  <button>Enviar</button>
</form>`

func TestExtraiFormComToken(t *testing.T) {
	fs := extraiForms(htmlComToken)
	if len(fs) != 1 {
		t.Fatalf("esperava 1 form, veio %d", len(fs))
	}
	f := fs[0]
	if f.metodo != "POST" {
		t.Errorf("método=%q", f.metodo)
	}
	if f.action != "/conta/email" {
		t.Errorf("action=%q", f.action)
	}
	if f.tokenNome != "_token" {
		t.Errorf("tokenNome=%q, queria _token", f.tokenNome)
	}
	if f.campos["email"] != "x@y.z" {
		t.Errorf("campo email=%q", f.campos["email"])
	}
	if _, ok := f.campos["Salvar"]; ok {
		t.Errorf("submit não deveria virar campo")
	}
}

func TestExtraiFormSemToken(t *testing.T) {
	fs := extraiForms(htmlSemToken)
	if len(fs) != 1 {
		t.Fatalf("esperava 1 form, veio %d", len(fs))
	}
	f := fs[0]
	if f.metodo != "POST" {
		t.Errorf("método=%q (aspas simples)", f.metodo)
	}
	if f.tokenNome != "" {
		t.Errorf("não devia achar token, veio %q", f.tokenNome)
	}
	if f.campos["valor"] != "100" || f.campos["para"] != "conta2" {
		t.Errorf("campos sem aspas mal parseados: %+v", f.campos)
	}
}

func TestEhTokenCSRF(t *testing.T) {
	sim := []string{"csrf", "_token", "authenticity_token", "__RequestVerificationToken", "csrfmiddlewaretoken", "X-CSRF"}
	for _, n := range sim {
		if !ehTokenCSRF(n, "hidden") {
			t.Errorf("%q devia ser token CSRF", n)
		}
	}
	nao := []string{"email", "valor", "senha", "user"}
	for _, n := range nao {
		if ehTokenCSRF(n, "text") {
			t.Errorf("%q não devia ser token CSRF", n)
		}
	}
}

func TestSameSite(t *testing.T) {
	if sameSite("sid=1; path=/; samesite=lax; httponly") != "lax" {
		t.Error("samesite lax não detectado")
	}
	if sameSite("sid=1; secure") != "" {
		t.Error("samesite ausente devia ser vazio")
	}
}

func TestTemFlag(t *testing.T) {
	if temFlag("secure_auth=xyz; SameSite=None; Path=/", "secure") {
		t.Error("nome 'secure_auth' não devia contar como atributo Secure")
	}
	if !temFlag("sid=1; Secure; HttpOnly", "secure") {
		t.Error("atributo Secure real não detectado")
	}
	if !temFlag("sid=1; secure", "Secure") {
		t.Error("case-insensitive do atributo falhou")
	}
}

func TestAceitouSemToken(t *testing.T) {
	casos := []struct {
		status   int
		loc, body string
		want     bool
		nome     string
	}{
		{200, "", "<html>ok</html>", true, "200 limpo"},
		{200, "", `<meta name="csrf-token" content="abc">`, true, "meta csrf-token não é bloqueio"},
		{200, "", "Invalid CSRF token.", false, "mensagem de bloqueio"},
		{302, "/login?next=/x", "", false, "3xx p/ login = rejeição"},
		{302, "/conta/atualizada", "", true, "3xx PRG de sucesso"},
		{403, "", "", false, "403"},
		{419, "", "", false, "419 (Laravel token expirado)"},
		{204, "", "", true, "204 aceito"},
		{500, "", "", false, "5xx não é aceitação"},
	}
	for _, c := range casos {
		got, _ := aceitouSemToken(c.status, c.loc, c.body)
		if got != c.want {
			t.Errorf("%s: aceitouSemToken(%d,%q,...)=%v, queria %v", c.nome, c.status, c.loc, got, c.want)
		}
	}
}
