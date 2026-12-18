package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func opcoesTeste(u string) opcoes {
	return opcoes{
		url: u, threads: 4, timeout: 5 * time.Second, limiar: 6,
		descobrir: true, api: true, userAgent: "formbrute-test",
		max: 50,
	}
}

func atacar(t *testing.T, o opcoes, usuarios, senhas []string) *bruteforce {
	t.Helper()
	tr, err := novoTransporte(o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithTimeout(context.Background(), 30*time.Second)
	defer stop()
	b := &bruteforce{o: o, tr: tr, stop: stop, inicio: time.Now()}
	b.cli = novoCliente(tr, o.timeout)
	alvo, err := b.descobrir(ctx)
	if err != nil {
		t.Fatalf("descoberta: %v", err)
	}
	if alvo == nil {
		t.Fatal("nenhum ponto de autenticação encontrado")
	}
	b.alvo = alvo
	if usuarios == nil {
		usuarios, _ = escolherUsuarios(o, alvo)
	}
	if err := b.calibrar(ctx, usuarios[0]); err != nil {
		t.Fatalf("calibração: %v", err)
	}
	b.rodar(ctx, usuarios, senhas, 0)
	return b
}

func achou(b *bruteforce, usuario, senha string) bool {
	for _, a := range b.achados {
		if a.usuario == usuario && a.senha == senha {
			return true
		}
	}
	return false
}

type alvoCSRF struct {
	mu      sync.Mutex
	tokens  map[string]string
	n       int
	usuario string
	senha   string
}

func (a *alvoCSRF) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if r.URL.Path != "/login" {
		http.NotFound(w, r)
		return
	}
	sess := ""
	if c, err := r.Cookie("SID"); err == nil {
		sess = c.Value
	}
	if r.Method == "POST" {
		r.ParseForm()
		if sess == "" || r.Form.Get("csrf") != a.tokens[sess] {
			http.Error(w, "token inválido", 403)
			return
		}
		delete(a.tokens, sess)
		if r.Form.Get("usuario") == a.usuario && r.Form.Get("senha") == a.senha {
			w.Header().Set("Location", "/painel")
			w.WriteHeader(302)
			return
		}
		fmt.Fprintf(w, `<html><form><input type=password name=senha></form>
			<p>Credenciais inválidas</p><span>%d</span></html>`, a.n)
		a.n++
		return
	}
	a.n++
	sess = "s" + strconv.Itoa(a.n)
	tok := "t" + strconv.Itoa(a.n)
	a.tokens[sess] = tok
	http.SetCookie(w, &http.Cookie{Name: "SID", Value: sess, Path: "/"})
	fmt.Fprintf(w, `<html><head><title>Entrar</title></head><body>
		<form method="POST" action="/login">
		<input type="hidden" name="csrf" value="%s">
		<input type="text" name="usuario"><input type="password" name="senha">
		<input type="submit" name="ok" value="Entrar"></form></body></html>`, tok)
}

func TestE2EFormularioComCSRFPorSessao(t *testing.T) {
	srv := httptest.NewServer(&alvoCSRF{tokens: map[string]string{}, usuario: "admin", senha: "monkey"})
	defer srv.Close()

	b := atacar(t, opcoesTeste(srv.URL+"/login"), []string{"admin"}, []string{"letmein", "monkey", "dragon"})
	if !b.alvo.Dinamico {
		t.Error("token dinâmico não detectado — o brute rodaria inteiro contra 403")
	}
	if !achou(b, "admin", "monkey") {
		t.Fatalf("credencial não encontrada; achados=%+v, tentativas=%d", b.achados, b.feitas)
	}
	if len(b.achados) != 1 {
		t.Fatalf("falso positivo junto: %+v", b.achados)
	}
}

func TestE2EDescobreAPaginaDeLogin(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `<html><title>Site</title><a href="/sobre">sobre</a></html>`)
	})
	mux.HandleFunc("/admin/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			r.ParseForm()
			if r.Form.Get("log") == "suporte" && r.Form.Get("pwd") == "abc123" {
				fmt.Fprint(w, `<html>Bem-vindo ao painel</html>`)
				return
			}
			fmt.Fprint(w, `<html><form><input type=password name=pwd></form>Invalid credentials</html>`)
			return
		}
		fmt.Fprint(w, `<html><title>Admin</title><form method=post>
			<input name=log><input type=password name=pwd></form></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	b := atacar(t, opcoesTeste(srv.URL), nil, []string{"abc123"})
	if !strings.HasSuffix(b.alvo.Envio, "/admin/login") {
		t.Fatalf("não descobriu a página de login: %s", b.alvo.Envio)
	}
	if !achou(b, "suporte", "abc123") {
		t.Fatalf("achados=%+v (tentativas=%d)", b.achados, b.feitas)
	}
}

func TestE2EBasic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "adm" || p != "senha123" {
			w.Header().Set("WWW-Authenticate", `Basic realm="restrito"`)
			http.Error(w, "unauthorized", 401)
			return
		}
		fmt.Fprint(w, "area restrita")
	}))
	defer srv.Close()

	b := atacar(t, opcoesTeste(srv.URL), nil, []string{"senha123"})
	if b.alvo.Tipo != "basic" {
		t.Fatalf("tipo=%s", b.alvo.Tipo)
	}
	if !achou(b, "adm", "senha123") {
		t.Fatalf("achados=%+v", b.achados)
	}
}

func TestE2EAPIJSON(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><title>App</title><div id=app></div><script src="/app.js"></script></html>`)
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `fetch("/api/login",{method:"POST"})`)
	})
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		corpo := make([]byte, 512)
		n, _ := r.Body.Read(corpo)
		s := string(corpo[:n])
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(s, `"admin"`) && strings.Contains(s, `"trustno1"`) {
			fmt.Fprint(w, `{"token":"eyJ..."}`)
			return
		}
		w.WriteHeader(401)
		fmt.Fprint(w, `{"error":"invalid credentials"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	o := opcoesTeste(srv.URL)
	b := atacar(t, o, []string{"admin"}, []string{"trustno1"})
	if b.alvo.Tipo != "api" || !strings.HasSuffix(b.alvo.Envio, "/api/login") {
		t.Fatalf("alvo=%+v", b.alvo)
	}
	if !achou(b, "admin", "trustno1") {
		t.Fatalf("achados=%+v", b.achados)
	}
}

func TestE2ENaoInventaAcertoEmAlvoRuidoso(t *testing.T) {
	var n int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		i := n
		mu.Unlock()
		if r.Method == "POST" {
			fmt.Fprintf(w, `<html><form><input type=password name=p></form>
				<!-- nonce %d %d --><p>Ops.</p></html>`, i, i*7919)
			return
		}
		fmt.Fprintf(w, `<html><form method=post><input name=u><input type=password name=p></form>
			<!-- nonce %d --></html>`, i)
	}))
	defer srv.Close()

	b := atacar(t, opcoesTeste(srv.URL), []string{"admin"}, []string{"a", "b", "c", "d", "e"})
	if len(b.achados) != 0 {
		t.Fatalf("inventou credencial em alvo ruidoso: %+v", b.achados)
	}
}

func TestE2EControleNegativoDerrubaAlvoQueAceitaTudo(t *testing.T) {
	var posts int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			mu.Lock()
			posts++
			n := posts
			mu.Unlock()
			if n <= 3 {
				fmt.Fprint(w, `<html><form><input type=password name=p></form>Invalid credentials</html>`)
				return
			}
			w.Header().Set("Location", "/painel")
			w.WriteHeader(302)
			return
		}
		fmt.Fprint(w, `<html><form method=post><input name=u><input type=password name=p></form></html>`)
	}))
	defer srv.Close()

	b := atacar(t, opcoesTeste(srv.URL), []string{"admin"}, []string{"x", "y", "z"})
	if len(b.achados) != 0 {
		t.Fatalf("alvo que aceita tudo virou credencial: %+v", b.achados)
	}
	if b.instavel == 0 {
		t.Fatal("o controle negativo não registrou instabilidade")
	}
}

func TestE2EUsuarioSetadoNoHTMLVenceAListaComum(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><form method=post><input name=usuario value="magnus">
			<input type=password name=senha></form></html>`)
	}))
	defer srv.Close()

	o := opcoesTeste(srv.URL)
	tr, _ := novoTransporte(o)
	b := &bruteforce{o: o, tr: tr, inicio: time.Now()}
	b.cli = novoCliente(tr, o.timeout)
	alvo, err := b.descobrir(context.Background())
	if err != nil || alvo == nil {
		t.Fatalf("descoberta: %v", err)
	}
	us, origem := escolherUsuarios(o, alvo)
	if len(us) != 1 || us[0] != "magnus" {
		t.Fatalf("usuários=%v (%s)", us, origem)
	}
}
