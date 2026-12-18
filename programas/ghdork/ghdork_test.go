package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const arquivoVazado = `# configuração de produção
DATABASE_URL=postgres://app:hunter2@db.interno:5432/app
AWS_ACCESS_KEY_ID=` + "AKIA" + "3MZQK7RJPX4WD2NF" + `
AWS_SECRET_ACCESS_KEY=` + "kR7vQm2XpL9wZaBn" + "CdEfGhIjKlMnOpQrStUvWxYz" + `
`

const arquivoExemplo = `# .env.example — copie para .env e preencha
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
OPENAI_API_KEY=sk-proj-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX
ANTHROPIC_API_KEY=your_key_here
GITHUB_TOKEN=ghp_000000000000000000000000000000000000
STRIPE_SECRET_KEY=${STRIPE_SECRET_KEY}
GROQ_API_KEY=gsk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
`

type falsoGitHub struct {
	*httptest.Server
	arquivos map[string]string
	reqs     int64
	tap429   int32
	quando   []time.Time
}

func novoFalsoGitHub(arquivos map[string]string) *falsoGitHub {
	f := &falsoGitHub{arquivos: arquivos}
	mux := http.NewServeMux()

	mux.HandleFunc("/search/code", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&f.reqs, 1)
		f.quando = append(f.quando, time.Now())
		if atomic.LoadInt32(&f.tap429) > 0 {
			atomic.AddInt32(&f.tap429, -1)
			w.Header().Set("retry-after", "1")
			w.WriteHeader(429)
			fmt.Fprint(w, `{"message":"You have exceeded a secondary rate limit"}`)
			return
		}
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"message":"Requires authentication"}`)
			return
		}
		var itens []map[string]any
		for k := range f.arquivos {
			p := strings.SplitN(k, ":", 2)
			itens = append(itens, map[string]any{
				"name": p[1], "path": p[1], "sha": "deadbeef",
				"html_url": "https://github.com/" + p[0] + "/blob/main/" + p[1],
				"repository": map[string]any{
					"full_name": p[0], "html_url": "https://github.com/" + p[0],
					"default_branch": "main",
				},
			})
		}
		json.NewEncoder(w).Encode(map[string]any{
			"total_count": len(itens), "incomplete_results": false, "items": itens})
	})

	mux.HandleFunc("/search/repositories", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&f.reqs, 1)
		json.NewEncoder(w).Encode(map[string]any{
			"total_count": 1, "incomplete_results": false,
			"items": []map[string]any{{
				"full_name": "acme/api", "html_url": "https://github.com/acme/api",
				"description": "api", "stargazers_count": 3, "default_branch": "main",
			}}})
	})

	mux.HandleFunc("/repos/", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&f.reqs, 1)
		resto := strings.TrimPrefix(r.URL.Path, "/repos/")
		i := strings.Index(resto, "/contents/")
		if i < 0 {
			w.WriteHeader(404)
			return
		}
		repo, path := resto[:i], resto[i+len("/contents/"):]
		conteudo, ok := f.arquivos[repo+":"+path]
		if !ok {
			w.WriteHeader(404)
			fmt.Fprint(w, `{"message":"Not Found"}`)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"content":  base64.StdEncoding.EncodeToString([]byte(conteudo)),
			"encoding": "base64", "size": len(conteudo),
		})
	})

	f.Server = httptest.NewServer(mux)
	return f
}

func rodarContra(t *testing.T, f *falsoGitHub, o *opcoes) *execucao {
	t.Helper()
	o.base = f.URL
	if o.max == 0 {
		o.max = 100
	}
	if o.c == 0 {
		o.c = 2
	}
	o.semVerif = true
	o.token = "token-de-teste"

	e := &execucao{o: o, ctx: context.Background(),
		cl: novoCliente(o.token, o.base, 100), vf: novoVerificador(false),
		recusas: map[string]int{}, vistos: map[string]bool{}}
	if err := e.carregarPadroes(); err != nil {
		t.Fatalf("carregarPadroes: %v", err)
	}
	e.varrer([]string{"teste in:file"})
	return e
}

func TestAchaSegredoReal(t *testing.T) {
	f := novoFalsoGitHub(map[string]string{"acme/api:.env": arquivoVazado})
	defer f.Close()
	e := rodarContra(t, f, &opcoes{chave: true})

	if len(e.achados) == 0 {
		t.Fatalf("não achou o AKID real; recusas: %v", e.recusas)
	}
	var achouAKID bool
	for _, a := range e.achados {
		if a.Valor == "AKIA"+"3MZQK7RJPX4WD2NF" {
			achouAKID = true
		}
	}
	if !achouAKID {
		t.Fatalf("o AKID real não saiu nos achados: %+v", e.achados)
	}
}

func TestNaoAchaExemploDeDocumentacao(t *testing.T) {
	f := novoFalsoGitHub(map[string]string{"acme/api:.env.example": arquivoExemplo})
	defer f.Close()
	e := rodarContra(t, f, &opcoes{chave: true})

	if len(e.achados) != 0 {
		for _, a := range e.achados {
			t.Errorf("FALSO POSITIVO: %s reportou %q (%s)", a.Padrao, a.Valor, a.Provedor)
		}
		t.Fatalf("%d falso(s) positivo(s) num arquivo que só tem exemplo de documentação", len(e.achados))
	}
	if len(e.recusas) == 0 {
		t.Fatal("nenhuma recusa registrada: o arquivo casou zero padrões, então o teste não mediu nada")
	}
	t.Logf("recusas por motivo: %v", e.recusas)
}

func TestRecusaTemMotivoPorExtenso(t *testing.T) {
	casos := []struct {
		valor, motivo string
		padrao        Padrao
	}{
		{"AKIAIOSFODNN7EXAMPLE", "literal-de-documentacao", acharPadrao(t, "aws-akid")},
		{"gsk_" + strings.Repeat("qz", 24), "entropia-baixa", acharPadrao(t, "groq")},
	}
	for _, c := range casos {
		r := avaliar(c.padrao, c.valor, c.valor)
		if r == nil {
			t.Fatalf("%q foi ACEITO; esperava recusa %s", c.valor, c.motivo)
		}
		if r.Motivo != c.motivo {
			t.Errorf("%q recusado por %q; esperava %q", c.valor, r.Motivo, c.motivo)
		}
		if r.Detalhe == "" {
			t.Errorf("%q recusado sem detalhe — descarte silencioso é indistinguível de bug", c.valor)
		}
	}
}

func TestValorSaiPorExtenso(t *testing.T) {
	f := novoFalsoGitHub(map[string]string{"acme/api:.env": arquivoVazado})
	defer f.Close()
	e := rodarContra(t, f, &opcoes{chave: true})

	const literal = "AKIA" + "3MZQK7RJPX4WD2NF"
	for _, a := range e.achados {
		if a.Padrao != "aws-akid" {
			continue
		}
		if a.Valor != literal {
			t.Fatalf("o valor saiu alterado: %q (esperava %q)", a.Valor, literal)
		}
		if strings.Contains(a.Valor, "*") || strings.Contains(a.Valor, "…") {
			t.Fatalf("há máscara no valor: %q", a.Valor)
		}
		if a.Impressao == "" || a.Impressao == a.Valor {
			t.Fatalf("a impressão digital tem de existir como campo EXTRA e ser diferente do valor")
		}
		return
	}
	t.Fatal("o achado do AKID não apareceu")
}

func TestRespeitaRetryAfter(t *testing.T) {
	f := novoFalsoGitHub(map[string]string{"acme/api:.env": arquivoVazado})
	defer f.Close()
	atomic.StoreInt32(&f.tap429, 1)

	cl := novoCliente("t", f.URL, 10)
	t0 := time.Now()
	_, _, err := cl.buscarCodigo(context.Background(), "teste in:file", 10)
	dur := time.Since(t0)
	if err != nil {
		t.Fatalf("erro depois do 429: %v", err)
	}
	if dur < time.Second {
		t.Fatalf("não recuou: a busca voltou em %s, mas o servidor pediu retry-after: 1", dur)
	}
	_, freadas, _ := cl.estatisticas()
	if freadas != 1 {
		t.Fatalf("recuos contados: %d; esperava 1", freadas)
	}
}

func TestSemTokenABuscaDeCodigoFalhaComMotivo(t *testing.T) {
	f := novoFalsoGitHub(map[string]string{"acme/api:.env": arquivoVazado})
	defer f.Close()

	cl := novoCliente("", f.URL, 10)
	_, _, err := cl.buscarCodigo(context.Background(), "teste in:file", 10)
	if err == nil {
		t.Fatal("sem token, a busca de código tem de falhar")
	}
	if !strings.Contains(err.Error(), "autenticação") {
		t.Fatalf("o erro não explica a causa: %v", err)
	}
}

func TestMaxAcimaDoTetoDoGitHubERecusado(t *testing.T) {
	if st := rodar([]string{"-chave", "-org", "x", "-max", "5000"}); st != 2 {
		t.Fatalf("-max 5000 devolveu %d; esperava 2 (recusa explícita, nunca rebaixar em silêncio)", st)
	}
}

func TestSemNadaAProcurarRecusa(t *testing.T) {
	if st := rodar([]string{}); st != 2 {
		t.Fatalf("sem modo nenhum devolveu %d; esperava 2", st)
	}
	if st := rodar([]string{"--flag-que-nao-existe"}); st != 2 {
		t.Fatalf("flag inexistente devolveu %d; esperava 2", st)
	}
}

func TestPadraoDoUsuario(t *testing.T) {
	const conteudo = "interno: ACME_KEY_9f2c1b7e4d0a6538ff1c2b3d4e5f6071\n"
	f := novoFalsoGitHub(map[string]string{"acme/api:cfg.yml": conteudo})
	defer f.Close()
	e := rodarContra(t, f, &opcoes{padroes: listaStr{`ACME_KEY_[0-9a-f]{32}`}})

	if len(e.achados) != 1 {
		t.Fatalf("padrão do usuário achou %d; esperava 1 (%+v)", len(e.achados), e.achados)
	}
	if e.achados[0].Valor != "ACME_KEY_9f2c1b7e4d0a6538ff1c2b3d4e5f6071" {
		t.Fatalf("valor errado: %q", e.achados[0].Valor)
	}
}

func TestNaoVerificavelNuncaViraMorta(t *testing.T) {
	v := novoVerificador(true)
	r := v.verificar(context.Background(), Padrao{Provedor: "Fulano", Verif: ""}, "abc", "")
	if r.Veredito != NAOVERIFICAVEL {
		t.Fatalf("provedor sem checagem deu %q; tem de ser NÃO VERIFICÁVEL", r.Veredito)
	}
	if r.Detalhe == "" {
		t.Fatal("NÃO VERIFICÁVEL sem motivo por extenso — silêncio aqui é o pior defeito da ferramenta")
	}
	r = v.verificar(context.Background(), acharPadrao(t, "aws-akid"), "AKIA"+"3MZQK7RJPX4WD2NF", "sem secret aqui")
	if r.Veredito != NAOVERIFICAVEL {
		t.Fatalf("AKID sem secret deu %q; tem de ser NÃO VERIFICÁVEL", r.Veredito)
	}
}

func TestVerificacaoDesligadaNaoTocaEmProvedor(t *testing.T) {
	v := novoVerificador(false)
	r := v.verificar(context.Background(), acharPadrao(t, "github-token"), "ghp_"+strings.Repeat("x", 36), "")
	if r.Veredito != NAOVERIFICAVEL {
		t.Fatalf("com -sem-verificar o veredito deu %q", r.Veredito)
	}
	if !strings.Contains(r.Detalhe, "sem-verificar") {
		t.Fatalf("o motivo não diz que foi a flag: %q", r.Detalhe)
	}
}

func TestCatalogoOrdenadoDoPrefixoMaisLongo(t *testing.T) {
	iAnt, iOpenAI := -1, -1
	for i, p := range catalogo {
		if p.Nome == "anthropic" {
			iAnt = i
		}
		if p.Nome == "openai-legado" {
			iOpenAI = i
		}
	}
	if iAnt < 0 || iOpenAI < 0 {
		t.Fatal("padrões esperados ausentes do catálogo")
	}
	if iAnt > iOpenAI {
		t.Fatalf("anthropic (%d) vem depois de openai-legado (%d): prefixo curto engoliria o longo", iAnt, iOpenAI)
	}
}

func TestChaveAnthropicNaoViraOpenAI(t *testing.T) {
	chave := "sk-ant-api03-" + strings.Repeat("aZ9-_", 18)
	brutos := casar("ANTHROPIC_API_KEY="+chave, nil)
	if len(brutos) == 0 {
		t.Fatal("não casou nada")
	}
	if brutos[0].Padrao.Nome != "anthropic" {
		t.Fatalf("casou como %q; esperava anthropic", brutos[0].Padrao.Nome)
	}
}

func TestAlvoDeclaradoEstreitaTodasAsConsultas(t *testing.T) {
	f := novoFalsoGitHub(map[string]string{"acme/api:.env": arquivoVazado})
	defer f.Close()

	var vistas []string
	f.Config.Handler = espiao(f.Config.Handler, &vistas)

	o := &opcoes{chave: true, repos: listaStr{"acme/api"}, palavras: listaStr{"acme"},
		base: f.URL, max: 10, c: 2, semVerif: true, token: "t", maxReq: 500}
	if _, err := executar(o); err != nil {
		t.Fatalf("executar: %v", err)
	}

	if len(vistas) == 0 {
		t.Fatal("nenhuma consulta de código foi feita")
	}
	for _, q := range vistas {
		if !strings.Contains(q, "repo:acme/api") {
			t.Errorf("consulta GLOBAL com alvo declarado: %q", q)
		}
	}
	t.Logf("%d consultas de código, todas escopadas", len(vistas))
}

func TestFixtureDeTesteNaoViraAchado(t *testing.T) {
	casos := []struct{ path, esperado string }{
		{"test/format-turns.test.ts", "test"},
		{"googlecloud/auth_test.go", "_test.go"},
		{"src/__tests__/keys.ts", "__tests__"},
		{"docs/configuracao.md", "documentação"},
		{"fixtures/env.json", "fixtures"},
		{"examples/basic/.env.example", "example"},
	}
	for _, c := range casos {
		if r := caminhoSuspeito(c.path); r == "" {
			t.Errorf("%q não foi reconhecido como caminho de teste/exemplo", c.path)
		}
	}
	for _, p := range []string{".env", "config/database.yml", "src/api/client.go",
		"deploy/terraform/main.tf", "app/settings.py"} {
		if r := caminhoSuspeito(p); r != "" {
			t.Errorf("%q foi recusado por caminho (%s) — é caminho de produção", p, r)
		}
	}
}

func TestChaveVivaEmArquivoDeTesteContinuaSendoAchado(t *testing.T) {
	const conteudo = "const fake = \"ghp_zK4mQ7xR2vN9pL5wB8cT3yH6dF1gJ0sA4eU7\";\n"
	f := novoFalsoGitHub(map[string]string{"acme/api:test/keys.test.ts": conteudo})
	defer f.Close()

	e := rodarContra(t, f, &opcoes{chave: true})
	if len(e.achados) != 0 {
		t.Fatalf("fixture de teste virou achado sem verificação: %+v", e.achados)
	}
	if e.recusas["caminho-de-teste-ou-exemplo"] == 0 {
		t.Fatal("a recusa por caminho não foi contada — descarte silencioso")
	}

	e2 := &execucao{o: &opcoes{base: f.URL, max: 10, c: 1, chave: true, token: "t", maxReq: 100},
		ctx: context.Background(), cl: novoCliente("t", f.URL, 100),
		vf: vivoSempre{}, recusas: map[string]int{}, vistos: map[string]bool{}}
	e2.varrer([]string{"teste in:file"})
	if len(e2.achados) != 1 {
		t.Fatalf("chave VIVA em test/ deu %d achados; esperava 1", len(e2.achados))
	}
	if e2.achados[0].Veredito != string(VIVA) {
		t.Fatalf("veredito %q", e2.achados[0].Veredito)
	}
}

type vivoSempre struct{}

func (vivoSempre) verificar(context.Context, Padrao, string, string) Resultado {
	return Resultado{VIVA, "conta=teste", 200}
}

func espiao(h http.Handler, dest *[]string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/search/code" {
			*dest = append(*dest, r.URL.Query().Get("q"))
		}
		h.ServeHTTP(w, r)
	})
}

func acharPadrao(t *testing.T, nome string) Padrao {
	t.Helper()
	for _, p := range catalogo {
		if p.Nome == nome {
			return p
		}
	}
	t.Fatalf("padrão %q não está no catálogo", nome)
	return Padrao{}
}
