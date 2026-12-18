package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

type supabaseFalso struct {
	publicas  map[string]int
	protegida map[string]bool
	linhas    map[string][]any
	settings  map[string]any
	buckets   []map[string]any
	objetos   map[string][]Objeto
	funcoes   map[string]int
	inseriu   map[string]bool
	spec      string
}

func (s *supabaseFalso) servidor(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()

	mux.HandleFunc("/rest/v1/", func(w http.ResponseWriter, r *http.Request) {
		tabela := strings.TrimPrefix(r.URL.Path, "/rest/v1/")
		w.Header().Set("Content-Type", "application/json")

		if tabela == "" {
			if r.Header.Get("apikey") == "" {
				w.WriteHeader(401)
				_, _ = w.Write([]byte(`{"message":"No API key found in request","hint":"No apikey request header or url param was found."}`))
				return
			}
			if s.spec == "" {
				w.WriteHeader(404)
				_, _ = w.Write([]byte(`{"message":"Access to schema is forbidden"}`))
				return
			}
			_, _ = w.Write([]byte(s.spec))
			return
		}

		if r.Method == "POST" {
			if s.inseriu[tabela] {
				w.WriteHeader(201)
				_, _ = w.Write([]byte(`[{"id":1}]`))
				return
			}
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"message":"new row violates row-level security policy","code":"42501"}`))
			return
		}

		if total, ok := s.publicas[tabela]; ok {
			corpo, _ := json.Marshal(s.linhas[tabela])
			w.Header().Set("Content-Range", "0-0/"+itoa(total))
			w.WriteHeader(206)
			_, _ = w.Write(corpo)
			return
		}
		if s.protegida[tabela] {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"message":"permission denied for table ` + tabela + `","code":"42501"}`))
			return
		}
		w.WriteHeader(404)
		_, _ = w.Write([]byte(`{"message":"Could not find the table 'public.` + tabela + `' in the schema cache","code":"PGRST205"}`))
	})

	mux.HandleFunc("/auth/v1/health", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"name":"GoTrue","version":"2.170.0","description":"GoTrue is a user registration and authentication API"}`))
	})
	mux.HandleFunc("/auth/v1/settings", func(w http.ResponseWriter, r *http.Request) {
		b, _ := json.Marshal(s.settings)
		_, _ = w.Write(b)
	})
	mux.HandleFunc("/auth/v1/signup", func(w http.ResponseWriter, r *http.Request) {
		if s.settings["disable_signup"] == true {
			w.WriteHeader(422)
			_, _ = w.Write([]byte(`{"msg":"Signups not allowed for this instance","error_code":"signup_disabled"}`))
			return
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if s.settings["mailer_autoconfirm"] != true {
			_, _ = w.Write([]byte(`{"user":{"id":"u-1","email":"` + body["email"] + `"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"tok-authenticated","token_type":"bearer",
			"user":{"id":"u-1","email":"` + body["email"] + `","role":"authenticated"}}`))
	})

	mux.HandleFunc("/storage/v1/version", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`"1.19.3"`))
	})
	mux.HandleFunc("/storage/v1/bucket", func(w http.ResponseWriter, r *http.Request) {
		if s.buckets == nil {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"message":"new row violates row-level security policy"}`))
			return
		}
		b, _ := json.Marshal(s.buckets)
		_, _ = w.Write(b)
	})
	mux.HandleFunc("/storage/v1/object/list/", func(w http.ResponseWriter, r *http.Request) {
		bucket := strings.TrimPrefix(r.URL.Path, "/storage/v1/object/list/")
		objs, ok := s.objetos[bucket]
		if !ok {
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"message":"Bucket not found"}`))
			return
		}
		b, _ := json.Marshal(objs)
		_, _ = w.Write(b)
	})
	mux.HandleFunc("/functions/v1/", func(w http.ResponseWriter, r *http.Request) {
		nome := strings.TrimPrefix(r.URL.Path, "/functions/v1/")
		st, ok := s.funcoes[nome]
		if !ok {
			w.WriteHeader(404)
			return
		}
		w.WriteHeader(st)
	})

	return httptest.NewServer(mux)
}

func alvoPadrao(t *testing.T) (*supabaseFalso, *httptest.Server) {
	t.Helper()
	s := &supabaseFalso{
		publicas:  map[string]int{"profiles": 1423, "waitlist": 0},
		protegida: map[string]bool{"orders": true, "api_keys": true},
		linhas: map[string][]any{
			"profiles": {map[string]any{
				"id": "1", "email": "admin@alvo.lab", "full_name": "Admin",
				"password_hash": "$2b$12$abc", "created_at": "2026-01-01",
			}},
			"waitlist": {},
		},
		settings: map[string]any{
			"disable_signup": false, "mailer_autoconfirm": true,
			"external": map[string]bool{"email": true, "github": true, "google": false},
		},
		funcoes: map[string]int{"send-email": 200, "admin": 401},
		objetos: map[string][]Objeto{"avatars": {{Name: "1.png"}, {Name: "2.png"}}},
	}
	srv := s.servidor(t)
	t.Cleanup(srv.Close)
	return s, srv
}

func jwtFalso(papel, ref string, exp time.Time) string {
	cab := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	corpo, _ := json.Marshal(map[string]any{
		"iss": "supabase", "ref": ref, "role": papel, "exp": exp.Unix(),
	})
	return cab + "." + base64.RawURLEncoding.EncodeToString(corpo) + ".assinatura-falsa"
}

func TestLerChaveDistinguePapel(t *testing.T) {
	anon := lerChave(jwtFalso("anon", "abcdefghijklmnopqrst", time.Now().Add(time.Hour)))
	if anon.Papel != "anon" || anon.Ref != "abcdefghijklmnopqrst" || anon.Expirada {
		t.Errorf("chave anon lida errado: %+v", anon)
	}
	svc := lerChave(jwtFalso("service_role", "x", time.Now().Add(time.Hour)))
	if svc.Papel != "service_role" {
		t.Errorf("service_role não reconhecida: %+v", svc)
	}
	if k := lerChave("sb_publishable_AbCdEfGhIjKlMnOp"); k.Formato != "publishable" || k.Papel != "anon" {
		t.Errorf("chave publishable lida errado: %+v", k)
	}
	if k := lerChave("sb_secret_AbCdEfGhIjKlMnOp"); k.Formato != "secret" || k.Papel != "service_role" {
		t.Errorf("chave secret lida errado: %+v", k)
	}
	if k := lerChave(jwtFalso("anon", "x", time.Now().Add(-time.Hour))); !k.Expirada {
		t.Error("chave vencida não foi marcada como expirada")
	}
}

func TestExtrairDoFrontEnd(t *testing.T) {
	bundle := `const SUPABASE_URL="https://abcdefghijklmnopqrst.supabase.co";
	const SUPABASE_ANON_KEY="` + jwtFalso("anon", "abcdefghijklmnopqrst", time.Now().Add(time.Hour)) + `";
	fetch(SUPABASE_URL+"/rest/v1/profiles");`
	urls, chaves := extrairDoTexto(bundle)
	if len(urls) == 0 || urls[0] != "https://abcdefghijklmnopqrst.supabase.co" {
		t.Errorf("URL do projeto não extraída: %v", urls)
	}
	if len(chaves) != 1 {
		t.Errorf("esperava 1 chave, veio %d: %v", len(chaves), chaves)
	}
}

func TestExtrairAchaInstanciaSelfHosted(t *testing.T) {
	bundle := `const client = createClient("http://172.20.9.10:8000", KEY);
	           await fetch("http://172.20.9.10:8000/rest/v1/users?select=*");`
	urls, _ := extrairDoTexto(bundle)
	achou := false
	for _, u := range urls {
		if u == "http://172.20.9.10:8000" {
			achou = true
		}
	}
	if !achou {
		t.Errorf("instância self-hosted não extraída: %v", urls)
	}
}

func TestIdentificarReconheceInstancia(t *testing.T) {
	_, srv := alvoPadrao(t)
	c := novoCliente(srv.URL, "", 5*time.Second, false)
	inst := c.identificar(context.Background())
	if !inst.EhSupabase {
		t.Fatal("instância não reconhecida")
	}
	if !strings.Contains(inst.GoTrue, "GoTrue") {
		t.Errorf("versão do GoTrue não lida: %q", inst.GoTrue)
	}
	if len(inst.Evidencia) < 2 {
		t.Errorf("evidência precisa dizer POR QUE reconheceu: %v", inst.Evidencia)
	}
}

func TestIdentificarNaoConfundeServidorComum(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		_, _ = w.Write([]byte("<html><body>404</body></html>"))
	}))
	defer srv.Close()
	if inst := novoCliente(srv.URL, "", 5*time.Second, false).identificar(context.Background()); inst.EhSupabase {
		t.Errorf("servidor comum classificado como Supabase: %v", inst.Evidencia)
	}
}

func TestTestarTabelaSeparaPublicaProtegidaEInexistente(t *testing.T) {
	_, srv := alvoPadrao(t)
	c := novoCliente(srv.URL, "chave", 5*time.Second, false)
	ctx := context.Background()

	pub := c.testarTabela(ctx, "profiles")
	if !pub.Legivel || !pub.Existe {
		t.Fatalf("tabela pública não detectada: %+v", pub)
	}
	if pub.Linhas != 1423 {
		t.Errorf("contagem do Content-Range não lida (esperava 1423): %d", pub.Linhas)
	}
	if len(pub.Colunas) == 0 {
		t.Error("colunas não extraídas — são metade do achado")
	}

	prot := c.testarTabela(ctx, "orders")
	if prot.Legivel {
		t.Error("tabela com RLS foi dada como legível")
	}
	if !prot.Existe || prot.Code != codePermissao {
		t.Errorf("42501 tem de confirmar que a relação EXISTE: %+v", prot)
	}

	nada := c.testarTabela(ctx, "tabela_que_nao_existe")
	if nada.Existe || nada.Code != codeNaoExiste {
		t.Errorf("PGRST205 tem de descartar o nome: %+v", nada)
	}
}

func TestContagemDesconhecidaNaoViraZero(t *testing.T) {
	if n := totalDoContentRange("0-0/*"); n != -1 {
		t.Errorf("contagem desconhecida virou %d", n)
	}
	if n := totalDoContentRange(""); n != -1 {
		t.Errorf("header ausente virou %d", n)
	}
	if n := totalDoContentRange("0-24/3572000"); n != 3572000 {
		t.Errorf("contagem lida errado: %d", n)
	}
}

func TestColunasSensiveisNaoCasamPorSubstringLarga(t *testing.T) {
	got := colunasSensiveisDe([]string{"password_hash", "email", "video_id", "identifier", "user_token", "title"})
	quer := map[string]bool{"password_hash": true, "email": true, "user_token": true}
	for _, g := range got {
		if !quer[g] {
			t.Errorf("coluna inocente marcada como sensível: %q", g)
		}
		delete(quer, g)
	}
	if len(quer) > 0 {
		t.Errorf("colunas sensíveis não detectadas: %v", quer)
	}
}

func TestEnumerarClassificaAListaInteira(t *testing.T) {
	_, srv := alvoPadrao(t)
	c := novoCliente(srv.URL, "chave", 5*time.Second, false)
	acessos := enumerar(context.Background(), c, []string{"profiles", "orders", "inexistente", "waitlist"}, 4)

	if len(acessos) != 4 {
		t.Fatalf("esperava 4 resultados, veio %d", len(acessos))
	}
	if acessos[0].Tabela != "profiles" || acessos[3].Tabela != "waitlist" {
		t.Error("a ordem do resultado precisa acompanhar a da entrada")
	}
	var pub, prot, nada int
	for _, a := range acessos {
		switch {
		case a.Legivel:
			pub++
		case a.Existe:
			prot++
		default:
			nada++
		}
	}
	if pub != 2 || prot != 1 || nada != 1 {
		t.Errorf("classificação errada: %d públicas, %d protegidas, %d inexistentes", pub, prot, nada)
	}
}

func TestSpecOpenAPIDispensaWordlist(t *testing.T) {
	s, _ := alvoPadrao(t)
	s.spec = `{"swagger":"2.0","definitions":{"profiles":{},"orders":{},"secrets":{}},
	          "paths":{"/":{},"/profiles":{},"/rpc/promote_user":{}}}`
	tabs := tabelasDaSpec(s.spec)
	if len(tabs) != 3 {
		t.Errorf("esperava 3 relações da spec, veio %v", tabs)
	}
	for _, tb := range tabs {
		if strings.HasPrefix(tb, "rpc/") {
			t.Errorf("função RPC entrou na lista de tabelas: %q", tb)
		}
	}
	if rpcs := funcoesDaSpec(s.spec); len(rpcs) != 1 || rpcs[0] != "promote_user" {
		t.Errorf("função RPC não extraída: %v", rpcs)
	}
}

func TestStorageSondaBucketQuandoListagemENegada(t *testing.T) {
	_, srv := alvoPadrao(t)
	c := novoCliente(srv.URL, "chave", 5*time.Second, false)
	ctx := context.Background()

	if _, status, _ := c.listarBuckets(ctx); status == 200 {
		t.Fatal("o alvo de teste devia negar a listagem de buckets")
	}
	existe, listavel, n := c.sondarBucket(ctx, "avatars")
	if !existe || !listavel || n != 2 {
		t.Errorf("bucket existente não sondado: existe=%v listavel=%v n=%d", existe, listavel, n)
	}
	if existe, _, _ := c.sondarBucket(ctx, "nao-existe"); existe {
		t.Error("bucket inexistente reportado como existente")
	}
}

func TestFuncaoSemJWTSeparaDeFuncaoProtegida(t *testing.T) {
	_, srv := alvoPadrao(t)
	c := novoCliente(srv.URL, "chave", 5*time.Second, false)
	ctx := context.Background()

	if existe, exigeJWT, _ := c.sondarFuncao(ctx, "send-email"); !existe || exigeJWT {
		t.Error("função anônima não detectada")
	}
	if existe, exigeJWT, _ := c.sondarFuncao(ctx, "admin"); !existe || !exigeJWT {
		t.Error("função protegida por JWT classificada errado")
	}
	if existe, _, _ := c.sondarFuncao(ctx, "nao-existe"); existe {
		t.Error("função inexistente reportada como existente")
	}
}

func TestAuthSettingsLeCadastroAberto(t *testing.T) {
	_, srv := alvoPadrao(t)
	c := novoCliente(srv.URL, "chave", 5*time.Second, false)
	cfg, err := c.authSettings(context.Background())
	if err != nil {
		t.Fatalf("erro lendo settings: %v", err)
	}
	if cfg.DisableSignup || !cfg.MailerAutoconfim {
		t.Errorf("configuração lida errado: %+v", cfg)
	}
	provs := cfg.provedoresAtivos()
	if len(provs) != 2 || provs[0] != "email" || provs[1] != "github" {
		t.Errorf("provedores ativos errados (e precisam vir ordenados): %v", provs)
	}
}

func TestCadastroDevolveSessaoQuandoAutoconfirmado(t *testing.T) {
	_, srv := alvoPadrao(t)
	c := novoCliente(srv.URL, "chave", 5*time.Second, false)
	s, status, err := c.cadastrar(context.Background(), "a@exemplo.invalid", "Senha!123")
	if err != nil || status >= 400 {
		t.Fatalf("cadastro falhou: status=%d err=%v", status, err)
	}
	if s.AccessToken == "" {
		t.Error("sessão imediata não veio — é o que prova o cadastro autoconfirmado")
	}
}

func TestCadastroRecusadoNaoInventaSessao(t *testing.T) {
	s, srv := alvoPadrao(t)
	s.settings["disable_signup"] = true
	c := novoCliente(srv.URL, "chave", 5*time.Second, false)
	sess, status, err := c.cadastrar(context.Background(), "a@exemplo.invalid", "Senha!123")
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if status < 400 || sess.AccessToken != "" {
		t.Errorf("cadastro desabilitado devia ser recusado: status=%d token=%q", status, sess.AccessToken)
	}
}

func TestInsertRecusadoQuandoHaPolitica(t *testing.T) {
	_, srv := alvoPadrao(t)
	c := novoCliente(srv.URL, "chave", 5*time.Second, false)
	status, _, err := c.inserir(context.Background(), "profiles", map[string]any{"full_name": marcaDeTeste("abc")})
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if status < 400 {
		t.Errorf("insert devia ser recusado pela política, veio %d", status)
	}
}

func TestInsertAceitoEDetectado(t *testing.T) {
	s, srv := alvoPadrao(t)
	s.inseriu = map[string]bool{"waitlist": true}
	c := novoCliente(srv.URL, "chave", 5*time.Second, false)
	status, corpo, err := c.inserir(context.Background(), "waitlist", map[string]any{"email": marcaDeTeste("abc")})
	if err != nil || status < 200 || status >= 300 {
		t.Fatalf("insert anônimo não foi aceito: status=%d err=%v corpo=%s", status, err, corpo)
	}
}

func TestColunaDeTesteEvitaIdentificadorECarimbo(t *testing.T) {
	if c := colunaTextoLivre([]string{"id", "created_at", "user_id", "message"}); c != "message" {
		t.Errorf("escolheu %q em vez da coluna de texto livre", c)
	}
	if c := colunaTextoLivre([]string{"id", "created_at"}); c != "" {
		t.Errorf("tabela sem coluna escrevível devolveu %q", c)
	}
}

func TestEmailsDoDumpViramInsumo(t *testing.T) {
	corpo := `[{"id":1,"email":"a@alvo.lab"},{"id":2,"email":"b@alvo.lab"},{"id":3,"email":"a@alvo.lab"}]`
	es := emailsDe(corpo)
	if len(es) != 2 {
		t.Errorf("esperava 2 e-mails únicos, veio %v", es)
	}
}

func TestRodarCompletoNaoQuebraEEmiteAchados(t *testing.T) {
	_, srv := alvoPadrao(t)
	o := &opcoes{
		url: srv.URL, key: jwtFalso("anon", "abcdefghijklmnopqrst", time.Now().Add(time.Hour)),
		limite: 5, conc: 4, timeout: 5 * time.Second,
		recon: true, tables: true, dump: true, storage: true, functions: true,
		tabelas: "profiles,orders,waitlist,inexistente",
	}
	if err := rodar(context.Background(), o); err != nil {
		t.Fatalf("execução completa falhou: %v", err)
	}
}

func TestRodarEmAlvoQueNaoESupabaseParaCedo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
	}))
	defer srv.Close()
	o := &opcoes{url: srv.URL, recon: true, tables: true, conc: 2, timeout: 3 * time.Second, limite: 5}
	if err := rodar(context.Background(), o); err != nil {
		t.Fatalf("alvo comum devia terminar limpo, veio erro: %v", err)
	}
}

func TestSaidaJSONEhNDJSONPuro(t *testing.T) {
	_, srv := alvoPadrao(t)

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	origStdout := os.Stdout
	os.Stdout = w
	jsonOut = true
	emitBegin([]string{"-u", srv.URL, "-all"})

	o := &opcoes{
		url: srv.URL, key: jwtFalso("anon", "abcdefghijklmnopqrst", time.Now().Add(time.Hour)),
		limite: 5, conc: 4, timeout: 5 * time.Second,
		recon: true, tables: true, dump: true, storage: true, functions: true,
		tabelas: "profiles,orders",
	}
	errRodar := rodar(context.Background(), o)
	finish(errRodar == nil, "")

	w.Close()
	os.Stdout = origStdout
	jsonOut = false
	saida, _ := io.ReadAll(r)

	if errRodar != nil {
		t.Fatalf("execução falhou: %v", errRodar)
	}
	linhas := strings.Split(strings.TrimSpace(string(saida)), "\n")
	if len(linhas) < 4 {
		t.Fatalf("stream curto demais (%d linhas): %s", len(linhas), saida)
	}
	var kinds []string
	for i, l := range linhas {
		var ev map[string]any
		if err := json.Unmarshal([]byte(l), &ev); err != nil {
			t.Fatalf("linha %d não é JSON: %q", i+1, l)
		}
		if ev["tool"] != toolName || ev["kind"] == nil {
			t.Errorf("linha %d sem kind/tool: %q", i+1, l)
		}
		kinds = append(kinds, ev["kind"].(string))
	}
	if kinds[0] != "begin" || kinds[len(kinds)-1] != "end" {
		t.Errorf("stream tem de abrir com begin e fechar com end: %v", kinds)
	}
	var temFinding, temLoot bool
	for _, k := range kinds {
		switch k {
		case "finding":
			temFinding = true
		case "loot":
			temLoot = true
		}
	}
	if !temFinding || !temLoot {
		t.Errorf("achados e loot não chegaram ao stream: %v", kinds)
	}
}

func TestChaveComAssinaturaCurtaAindaEClassificada(t *testing.T) {
	tok := jwtFalso("anon", "abcdefghijklmnopqrst", time.Now().Add(time.Hour))
	curta := strings.Join(append(strings.Split(tok, ".")[:2], "sig"), ".")
	if k := lerChave(curta); k.Papel != "anon" || k.Formato != "jwt" {
		t.Errorf("chave com assinatura curta não classificada: %+v", k)
	}
	if k := lerChave("eyJnaorepresentaumjwt"); k.Formato != "desconhecido" {
		t.Errorf("texto que não é JWT foi aceito: %+v", k)
	}
}

func fmtSscan(s string, v *int) (int, error) { return fmt.Sscan(s, v) }

func TestNormalizarAlvoAceitaNomePortaEURL(t *testing.T) {
	casos := []struct {
		bruto string
		porta int
		quer  string
	}{
		{"alvo-a.lab", 0, "http://alvo-a.lab"},
		{"alvo-a.lab", 8000, "http://alvo-a.lab:8000"},
		{"alvo-a.lab:8000", 0, "http://alvo-a.lab:8000"},
		{"alvo-a.lab:3000", 8000, "http://alvo-a.lab:3000"},
		{"172.20.9.10", 54321, "http://172.20.9.10:54321"},
		{"alvo-a.lab", 443, "https://alvo-a.lab"},
		{"https://x.supabase.co", 0, "https://x.supabase.co"},
		{"https://x.supabase.co/painel/1", 0, "https://x.supabase.co"},
		{"http://alvo:8000/app?q=1", 0, "http://alvo:8000"},
		{"http://alvo-a.lab:80", 0, "http://alvo-a.lab"},
		{"[::1]:8000", 0, "http://[::1]:8000"},
	}
	for _, c := range casos {
		got, err := normalizarAlvo(c.bruto, c.porta)
		if err != nil {
			t.Errorf("normalizarAlvo(%q, %d) devolveu erro: %v", c.bruto, c.porta, err)
			continue
		}
		if got != c.quer {
			t.Errorf("normalizarAlvo(%q, %d) = %q, queria %q", c.bruto, c.porta, got, c.quer)
		}
	}
}

func TestNormalizarAlvoRecusaEntradaQuebrada(t *testing.T) {
	for _, bruto := range []string{"", "   ", "ftp://alvo.lab", "alvo.lab:99999", "alvo.lab:porta", "http:///caminho"} {
		if got, err := normalizarAlvo(bruto, 0); err == nil {
			t.Errorf("normalizarAlvo(%q) devia falhar, devolveu %q", bruto, got)
		}
	}
}

func TestPortaEscolhidaChegaNaRequisicao(t *testing.T) {
	_, srv := alvoPadrao(t)
	host := strings.TrimPrefix(srv.URL, "http://")
	nome, portaTxt, _ := strings.Cut(host, ":")
	porta := 0
	if _, err := fmtSscan(portaTxt, &porta); err != nil {
		t.Fatalf("porta do servidor de teste ilegível: %v", err)
	}

	o := &opcoes{url: nome, porta: porta, recon: true, conc: 2, limite: 5, timeout: 5 * time.Second}
	if err := rodar(context.Background(), o); err != nil {
		t.Fatalf("execução com alvo por nome+porta falhou: %v", err)
	}
	if o.url != "http://"+host {
		t.Errorf("alvo normalizado virou %q, queria %q", o.url, "http://"+host)
	}
}

func aplicacaoFalsa(t *testing.T, instancia, chave string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>App</title></head><body>
				<div id="root"></div><script type="module" src="/assets/index-a1b2.js"></script>
				</body></html>`))
		case "/assets/index-a1b2.js":
			_, _ = w.Write([]byte(`import{createClient as c}from"./vendor.js";
				const U="` + instancia + `",K="` + chave + `";
				export const supabase=c(U,K);`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestAutodetectSegueDoAlvoAteAInstancia(t *testing.T) {
	_, supa := alvoPadrao(t)
	chave := jwtFalso("anon", "abcdefghijklmnopqrst", time.Now().Add(time.Hour))
	app := aplicacaoFalsa(t, supa.URL, chave)

	c := novoCliente(app.URL, "", 5*time.Second, false)
	d := autodetectar(context.Background(), c, &opcoes{})

	if d.Instancia != supa.URL {
		t.Errorf("instância não descoberta no bundle: %q (queria %q)", d.Instancia, supa.URL)
	}
	if d.Chave != chave {
		t.Errorf("chave não extraída do bundle: %q", d.Chave)
	}
	if len(d.Arquivos) < 2 {
		t.Errorf("o autodetect precisa ler a raiz E os scripts: %v", d.Arquivos)
	}
}

func TestRodarComAutoAuditaAInstanciaDescoberta(t *testing.T) {
	_, supa := alvoPadrao(t)
	chave := jwtFalso("anon", "abcdefghijklmnopqrst", time.Now().Add(time.Hour))
	app := aplicacaoFalsa(t, supa.URL, chave)

	o := &opcoes{url: app.URL, auto: true, recon: true, tables: true,
		tabelas: "profiles,orders", limite: 5, conc: 4, timeout: 5 * time.Second}
	if err := rodar(context.Background(), o); err != nil {
		t.Fatalf("execução com -auto falhou: %v", err)
	}
	if o.url != supa.URL {
		t.Errorf("a auditoria ficou no alvo primário (%s) em vez de seguir para a instância (%s)", o.url, supa.URL)
	}
	if o.key != chave {
		t.Error("a chave descoberta não foi adotada — a auditoria rodaria cega")
	}
}

func TestAlvoQueNaoESupabaseDisparaAutodetectSozinho(t *testing.T) {
	_, supa := alvoPadrao(t)
	chave := jwtFalso("anon", "abcdefghijklmnopqrst", time.Now().Add(time.Hour))
	app := aplicacaoFalsa(t, supa.URL, chave)

	o := &opcoes{url: app.URL, recon: true, conc: 2, limite: 5, timeout: 5 * time.Second}
	if err := rodar(context.Background(), o); err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if o.url != supa.URL {
		t.Errorf("o autodetect implícito não seguiu para a instância: %q", o.url)
	}
}

func TestAutodetectPrefereServiceRole(t *testing.T) {
	anon := jwtFalso("anon", "ref", time.Now().Add(time.Hour))
	svc := jwtFalso("service_role", "ref", time.Now().Add(time.Hour))
	var d Descoberta
	considerar(&d, "app.js", `const K="`+anon+`";`)
	considerar(&d, "admin.js", `const A="`+svc+`";`)
	if d.Papel != "service_role" {
		t.Errorf("a chave mais poderosa tem de vencer (mede o pior caso): papel=%q", d.Papel)
	}
	considerar(&d, "outro.js", `const K2="`+anon+`";`)
	if d.Papel != "service_role" {
		t.Error("uma chave anon posterior rebaixou a service_role já descoberta")
	}
}

func TestAutodetectIgnoraScriptDeTerceiro(t *testing.T) {
	if u := absoluto("http://alvo.lab", "https://cdn.terceiro.io/react.js"); u != "" {
		t.Errorf("script de CDN de terceiro virou alvo de download: %q", u)
	}
	if u := absoluto("http://alvo.lab", "/assets/app.js"); u != "http://alvo.lab/assets/app.js" {
		t.Errorf("caminho absoluto resolvido errado: %q", u)
	}
	if u := absoluto("http://alvo.lab", "./app.js"); u != "http://alvo.lab/app.js" {
		t.Errorf("caminho relativo resolvido errado: %q", u)
	}
}

func TestAutodetectEmSiteSemSupabaseNaoInventa(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body><h1>site comum</h1></body></html>`))
	}))
	defer srv.Close()
	c := novoCliente(srv.URL, "", 5*time.Second, false)
	d := autodetectar(context.Background(), c, &opcoes{})
	if d.Instancia != "" || d.Chave != "" {
		t.Errorf("site sem Supabase produziu descoberta: %+v", d)
	}
}

func TestExtrairAchaInstanciaMinificadaPelaProximidade(t *testing.T) {
	chave := jwtFalso("anon", "ref", time.Now().Add(time.Hour))
	bundle := `import{createClient as c}from"./vendor.js";` +
		`const U="http://172.20.9.10:8000",K="` + chave + `";export const s=c(U,K);`
	urls, chaves := extrairDoTexto(bundle)
	if len(urls) != 1 || urls[0] != "http://172.20.9.10:8000" {
		t.Errorf("instância minificada não extraída: %v", urls)
	}
	if len(chaves) != 1 {
		t.Errorf("chave não extraída: %v", chaves)
	}
}

func TestProximidadeIgnoraTerceiroEEndpoint(t *testing.T) {
	chave := jwtFalso("anon", "ref", time.Now().Add(time.Hour))
	bundle := `const f="https://fonts.googleapis.com";const api="http://alvo.lab/api/v2/pedidos";` +
		`const K="` + chave + `";`
	urls, _ := extrairDoTexto(bundle)
	for _, u := range urls {
		if strings.Contains(u, "googleapis") || strings.Contains(u, "/api/") {
			t.Errorf("URL de terceiro ou endpoint virou instância: %q", u)
		}
	}
}

func TestProximidadeExigeChaveDeProjeto(t *testing.T) {
	if urls, _ := extrairDoTexto(`const U="http://alvo.lab:8000";const K="segredo-qualquer";`); len(urls) != 0 {
		t.Errorf("URL sem chave de projeto virou instância: %v", urls)
	}
}

func TestNomeQueNaoResolveEhErroNaoVeredito(t *testing.T) {
	o := &opcoes{url: "nome-que-nao-existe-em-lugar-nenhum.invalid", porta: 8000,
		recon: true, all: true, auto: true, conc: 2, limite: 5, timeout: 3 * time.Second}
	err := rodar(context.Background(), o)
	if err == nil {
		t.Fatal("falha de rede tem de virar ERRO (end ok:false), não um achado info")
	}
	msg := err.Error()
	if !strings.Contains(msg, "não resolve") {
		t.Errorf("a causa precisa estar na mensagem: %q", msg)
	}
	if !strings.Contains(msg, "ctf-host add") {
		t.Errorf("a mensagem precisa dizer o que fazer: %q", msg)
	}
	if strings.Contains(msg, "não parece uma instância") {
		t.Errorf("erro de rede não pode virar veredito sobre o alvo: %q", msg)
	}
}

func TestConexaoRecusadaExplicaAPorta(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	srv.Close()

	o := &opcoes{url: url, recon: true, conc: 2, limite: 5, timeout: 3 * time.Second}
	err := rodar(context.Background(), o)
	if err == nil {
		t.Fatal("conexão recusada tem de virar erro")
	}
	if !strings.Contains(err.Error(), "recusada") || !strings.Contains(err.Error(), "portscan") {
		t.Errorf("a mensagem precisa nomear a causa e sugerir conferir a porta: %q", err)
	}
}

func TestAlvoQueRespondeENaoESupabaseContinuaSendoVeredito(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		_, _ = w.Write([]byte("<html>nada aqui</html>"))
	}))
	defer srv.Close()
	o := &opcoes{url: srv.URL, recon: true, conc: 2, limite: 5, timeout: 3 * time.Second}
	if err := rodar(context.Background(), o); err != nil {
		t.Fatalf("alvo que responde não pode virar erro de rede: %v", err)
	}
}

func TestExplicarErroDeRedeCobreAsCausasDoLaboratorio(t *testing.T) {
	casos := []struct{ err, quer string }{
		{"dial tcp: lookup alvo-a.lab: no such host", "não resolve"},
		{"dial tcp 172.20.9.206:8000: connect: connection refused", "recusada"},
		{"dial tcp 172.20.9.206:8000: i/o timeout", "tempo"},
		{"dial tcp 172.20.9.206:8000: connect: no route to host", "rota"},
	}
	for _, c := range casos {
		causa, saida := explicarErroDeRede("http://alvo-a.lab:8000", fmt.Errorf("%s", c.err))
		if !strings.Contains(causa, c.quer) {
			t.Errorf("erro %q → causa %q, queria conter %q", c.err, causa, c.quer)
		}
		if saida == "" {
			t.Errorf("erro %q não disse o que fazer", c.err)
		}
	}
}
