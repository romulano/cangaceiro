package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const fixWebpack14 = `(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[931],{8847:function(n,e,t){Promise.resolve().then(t.bind(t,8490))},8490:function(n,e,t){"use strict";t.r(e),t.d(e,{apagarNotaAction:function(){return i},default:function(){return f},invalidarCacheAction:function(){return u},listarMinhasNotasAction:function(){return o}});var a=t(3827),c=t(4090);t(5355);var r=t(3472),i=(0,r.$)("69b5e961d060d7ec7eabde762c64ed78cf39c08e"),o=(0,r.$)("ff84913fb7714e78cf653fe63c05cd1be7befed3"),u=(0,r.$)("3ddda8520f2455ca88a51d1bffd3554a17a3981d");function f(){let[n,e]=(0,c.useState)("");async function t(){let{notas:n,total:t}=await o();e(t+" notas: "+n.map(n=>n.texto).join(", "))}async function r(){let{ok:n}=await u();e("cache "+n)}async function f(){let{apagado:n}=await i({id:"a1c4f6e2-9b3d-4f18-8f2a-51c0de7a1b44"});e("apagado "+n)}return(0,a.jsxs)("main",{children:[(0,a.jsx)("h1",{children:"Notas"}),(0,a.jsx)("button",{onClick:t,children:"carregar"}),(0,a.jsx)("button",{onClick:r,children:"invalidar"}),(0,a.jsx)("button",{onClick:f,children:"apagar"}),(0,a.jsx)("p",{children:n})]})}},3472:function(n,e,t){"use strict";Object.defineProperty(e,"$",{enumerable:!0,get:function(){return c}});let a=t(5355);function c(n){let{createServerReference:e}=t(7355);return e(n,a.callServer)}}},function(n){n.O(0,[971,69,744],function(){return n(n.s=8847)}),_N_E=n.O()}]);`

const fixWebpackCallee = `(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[166],{3501:function(e,n,r){"use strict";r.r(n),r.d(n,{comprarCreditosAction:function(){return i},default:function(){return u}});var t=r(3827),c=r(4090);r(5355);var i=(0,r(3472).$)("23357a55f739bd81dc3abcda6a625e03abaab394");function u(){let[e,n]=(0,c.useState)("");async function r(){let{saldo:e}=await i({credits:10});n("saldo "+e)}return null}},3472:function(e,n,r){"use strict";Object.defineProperty(n,"$",{enumerable:!0,get:function(){return c}});let t=r(5355);function c(e){let{createServerReference:n}=r(7355);return n(e,t.callServer)}}}]);`

const fixTurbopack = `"use strict";__turbopack_esm__({"acaoTurboAction":()=>z,"default":()=>w});var r=__turbopack_import__("react-server-dom/client");
var t=createServerReference("a41c7f0b2e9d64358fbc10d7e5a9236c40b8e1d7",r.callServer,void 0,r.findSourceMapURL,"listarNotasAction"),z=(0,r.createServerReference)("b52d80c13fae7546a0cd21e8f6ba347d51c9f2e8",r.callServer);
async function w(){let{itens:a,total:b}=await t();return a.length+b}
fetch("/api/v2/notas");var q=` + "`/api/v2/orgs/${x}/members`" + `;`

func TestMineracaoWebpack14SemQuintoArgumento(t *testing.T) {
	as := minerarAcoes(Chunk{URL: "http://alvo/_next/static/chunks/app/page-x.js", Texto: fixWebpack14, Rota: "/"})
	porID := map[string]*Acao{}
	for _, a := range as {
		porID[a.ID] = a
	}
	casos := []struct{ id, nome string }{
		{"ff84913fb7714e78cf653fe63c05cd1be7befed3", "listarMinhasNotasAction"},
		{"3ddda8520f2455ca88a51d1bffd3554a17a3981d", "invalidarCacheAction"},
		{"69b5e961d060d7ec7eabde762c64ed78cf39c08e", "apagarNotaAction"},
	}
	for _, c := range casos {
		a := porID[c.id]
		if a == nil {
			t.Fatalf("id %s não foi minerado", c.id)
		}
		if a.Nome != c.nome {
			t.Errorf("id %s: nome %q, esperado %q", c.id, a.Nome, c.nome)
		}
		if a.NomeSrc != "export" {
			t.Errorf("id %s: namesrc %q, esperado export (o 5.º argumento não existe neste build)", c.id, a.NomeSrc)
		}
	}
	if got := strings.Join(porID["ff84913fb7714e78cf653fe63c05cd1be7befed3"].Prev, ","); got != "notas,total" {
		t.Errorf("previsão de listarMinhasNotasAction = %q, esperado \"notas,total\"", got)
	}
	if got := strings.Join(porID["3ddda8520f2455ca88a51d1bffd3554a17a3981d"].Prev, ","); got != "ok" {
		t.Errorf("previsão de invalidarCacheAction = %q, esperado \"ok\"", got)
	}
	ap := porID["69b5e961d060d7ec7eabde762c64ed78cf39c08e"]
	if ap.ArgSrc != "chunk" || !strings.Contains(ap.Args, "a1c4f6e2-9b3d-4f18-8f2a-51c0de7a1b44") {
		t.Errorf("apagarNotaAction: args=%q argsrc=%q", ap.Args, ap.ArgSrc)
	}
}

func TestMineracaoCalleeComChamadaDentro(t *testing.T) {
	as := minerarAcoes(Chunk{URL: "u", Texto: fixWebpackCallee, Rota: "/cobranca"})
	if len(as) != 1 {
		t.Fatalf("esperava 1 ação, veio %d", len(as))
	}
	a := as[0]
	if a.ID != "23357a55f739bd81dc3abcda6a625e03abaab394" {
		t.Fatalf("id errado: %s", a.ID)
	}
	if a.Nome != "comprarCreditosAction" || a.NomeSrc != "export" {
		t.Fatalf("nome=%q namesrc=%q — a forma (0,r(3472).$)(\"hex\") tem que ser seguida até a tabela de exports", a.Nome, a.NomeSrc)
	}
	if a.Args != `[{"credits":10}]` || a.ArgSrc != "chunk" {
		t.Errorf("args=%q argsrc=%q", a.Args, a.ArgSrc)
	}
}

func TestMineracaoTurbopackComQuintoArgumento(t *testing.T) {
	as := minerarAcoes(Chunk{URL: "u", Texto: fixTurbopack, Rota: "/"})
	porID := map[string]*Acao{}
	for _, a := range as {
		porID[a.ID] = a
	}
	a := porID["a41c7f0b2e9d64358fbc10d7e5a9236c40b8e1d7"]
	if a == nil || a.Nome != "listarNotasAction" || a.NomeSrc != "arg5" {
		t.Fatalf("o 5.º argumento é o nome e tem que ganhar da tabela de exports: %#v", a)
	}
	if got := strings.Join(a.Prev, ","); got != "itens,total" {
		t.Errorf("previsão = %q", got)
	}
	b := porID["b52d80c13fae7546a0cd21e8f6ba347d51c9f2e8"]
	if b == nil {
		t.Fatal("a forma (0,r.createServerReference)(\"hex\",callServer) não foi minerada")
	}
	if b.Nome != "acaoTurboAction" || b.NomeSrc != "export" {
		t.Errorf("sem 5.º argumento o nome vem de __turbopack_esm__: nome=%q src=%q", b.Nome, b.NomeSrc)
	}
}

func TestNomeDesconhecidoNaoEChute(t *testing.T) {
	txt := `var e=require("next/dist/client/app-call-server");var x=createServerReference("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",e.callServer);`
	as := minerarAcoes(Chunk{URL: "u", Texto: txt, Rota: "/"})
	if len(as) != 1 {
		t.Fatalf("esperava 1 ação, veio %d", len(as))
	}
	if as[0].Nome != "" || as[0].NomeSrc != "desconhecido" {
		t.Fatalf("nome=%q namesrc=%q — chutar nome aqui seria inventar o rótulo do achado", as[0].Nome, as[0].NomeSrc)
	}
}

func TestChunkSemRuntimeNaoViraAcao(t *testing.T) {
	txt := `var commit="da39a3ee5e6b4b0d3255bfef95601890afd80709";`
	if as := minerarAcoes(Chunk{URL: "u", Texto: txt, Rota: "/"}); len(as) != 0 {
		t.Fatalf("40 hex sem createServerReference/callServer não é ação: %#v", as)
	}
}

func TestRotasDoBundle(t *testing.T) {
	rs := minerarRotas(fixTurbopack)
	tem := func(p string) bool {
		for _, r := range rs {
			if r == p {
				return true
			}
		}
		return false
	}
	if !tem("/api/v2/notas") {
		t.Errorf("string de rota literal não foi extraída: %v", rs)
	}
	if !tem("/api/v2/orgs/{}/members") {
		t.Errorf("template literal tem que virar template com {}: %v", rs)
	}
}

const specCiclo = `{
 "openapi":"3.0.3","info":{"title":"t","version":"1"},
 "paths":{
  "/a/{id}":{"post":{
    "parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],
    "requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/A"}}}},
    "responses":{"200":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/A"}}}}}}}},
 "components":{"schemas":{
   "A":{"type":"object","required":["nome","child"],"properties":{
        "nome":{"type":"string"},"child":{"$ref":"#/components/schemas/B"}}},
   "B":{"type":"object","required":["cod","parent"],"properties":{
        "cod":{"type":"integer"},"parent":{"$ref":"#/components/schemas/A"}}}}}}`

func TestRefComCicloTermina(t *testing.T) {
	d, err := carregarSpec([]byte(specCiclo), "t")
	if err != nil {
		t.Fatal(err)
	}
	eps := d.Endpoints()
	if len(eps) != 1 {
		t.Fatalf("esperava 1 operação, veio %d", len(eps))
	}
	var corpo map[string]any
	if err := json.Unmarshal([]byte(eps[0].Body), &corpo); err != nil {
		t.Fatalf("corpo mínimo não é JSON válido: %q", eps[0].Body)
	}
	if corpo["nome"] != "apisurf" {
		t.Errorf("required de tipo string tem que sair preenchido: %v", corpo)
	}
	child, ok := corpo["child"].(map[string]any)
	if !ok {
		t.Fatalf("child ausente: %v", corpo)
	}
	if _, temParent := child["parent"]; temParent {
		t.Errorf("o ciclo A->B->A tem que ser CORTADO (campo omitido), não seguido: %v", child)
	}
	if got := strings.Join(eps[0].RespProps, ","); got != "child,nome" {
		t.Errorf("properties do 200 = %q", got)
	}
	if len(eps[0].Params) != 1 || eps[0].Params[0] != "id" {
		t.Errorf("parâmetros de caminho = %v", eps[0].Params)
	}
}

const specSwagger2 = `{"swagger":"2.0","basePath":"/api","paths":{
 "/notas":{"post":{
   "parameters":[{"in":"body","name":"b","schema":{"$ref":"#/definitions/Nota"}}],
   "responses":{"200":{"schema":{"$ref":"#/definitions/Nota"}}}}}},
 "definitions":{"Nota":{"type":"object","required":["texto","tags"],"properties":{
   "texto":{"type":"string"},"tags":{"type":"array","items":{"type":"string","enum":["a","b"]}}}}}}`

func TestSwagger2ComBasePathEDefinitions(t *testing.T) {
	d, err := carregarSpec([]byte(specSwagger2), "t")
	if err != nil {
		t.Fatal(err)
	}
	eps := d.Endpoints()
	if len(eps) != 1 || eps[0].Path != "/api/notas" {
		t.Fatalf("basePath não foi aplicado: %#v", eps)
	}
	if eps[0].Body != `{"tags":["a"],"texto":"apisurf"}` {
		t.Errorf("corpo mínimo do swagger 2.0 = %q", eps[0].Body)
	}
	if got := strings.Join(eps[0].RespProps, ","); got != "tags,texto" {
		t.Errorf("properties do 200 = %q", got)
	}
}

const specPostman = `{"info":{"name":"c","schema":"https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
 "variable":[{"key":"baseUrl","value":"https://alvo.lab"}],
 "item":[{"name":"n1","item":[{"name":"n2","item":[
   {"name":"folha","request":{"method":"POST","url":{"raw":"{{baseUrl}}/v3/pagar/{id}"},
     "header":[{"key":"X-Teste","value":"1"},{"key":"Cookie","value":"nao-deve-passar"}],
     "body":{"raw":"{\"v\":1}"}}}]}]}]}`

func TestPostmanV21Aninhado(t *testing.T) {
	d, err := carregarSpec([]byte(specPostman), "t")
	if err != nil {
		t.Fatal(err)
	}
	if d.tipo != "postman21" {
		t.Fatalf("tipo = %q", d.tipo)
	}
	eps := d.Endpoints()
	if len(eps) != 1 {
		t.Fatalf("item aninhado em 3 níveis tem que ser alcançado: %d", len(eps))
	}
	e := eps[0]
	if e.Path != "/v3/pagar/{id}" || e.Method != "POST" {
		t.Errorf("%s %s", e.Method, e.Path)
	}
	if len(e.Params) != 1 || e.Params[0] != "id" {
		t.Errorf("params = %v", e.Params)
	}
	for _, h := range e.Headers {
		if strings.EqualFold(h.K, "Cookie") {
			t.Errorf("Cookie do arquivo NÃO pode entrar no corpus")
		}
	}
}

func TestYAMLERecusada(t *testing.T) {
	y := "openapi: \"3.0.3\"\ninfo:\n  title: x\npaths:\n  /a:\n    get: {}\n"
	_, err := carregarSpec([]byte(y), "spec.yaml")
	if err == nil {
		t.Fatal("YAML tem que ser RECUSADA, não adivinhada")
	}
	if !strings.Contains(err.Error(), "YAML") {
		t.Errorf("a recusa precisa dizer o motivo: %v", err)
	}
}

const corpoIdents = `{"data":{"items":[
 {"id":"7c9e6679-7425-40de-944b-e07fc1f90ae7","slug":"acme-sa","conta":42},
 {"id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","objId":"507f1f77bcf86cd799439011"}]},
 "total":2,"mensagem":"tudo certo com 24 caracteres"}`

func TestMineracaoDeIdentificadorComJPath(t *testing.T) {
	ids := minerarIdents(corpoIdents, "http://alvo/v2/orgs")
	quero := map[string]string{
		"7c9e6679-7425-40de-944b-e07fc1f90ae7": "uuid",
		"01ARZ3NDEKTSV4RRFFQ69G5FAV":           "ulid",
		"507f1f77bcf86cd799439011":             "objectid",
		"acme-sa":                              "slug",
	}
	achei := map[string]bool{}
	for _, id := range ids {
		if tipo, ok := quero[id.Valor]; ok {
			achei[id.Valor] = true
			if id.Tipo != tipo {
				t.Errorf("%s: tipo %q, esperado %q", id.Valor, id.Tipo, tipo)
			}
			if !strings.HasPrefix(id.JPath, "data.items[]") {
				t.Errorf("%s: jpath %q — o caminho é o que liga o identificador ao recurso", id.Valor, id.JPath)
			}
		}
	}
	for v := range quero {
		if !achei[v] {
			t.Errorf("identificador %s não foi minerado", v)
		}
	}
	for _, id := range ids {
		if id.Valor == "2" {
			t.Errorf("`total` não é identificador: %#v", id)
		}
	}
}

func TestParametroSemIdentificadorNaoViraUm(t *testing.T) {
	tab := novaTabela(minerarIdents(`{"data":{"orgs":[{"id":"7c9e6679-7425-40de-944b-e07fc1f90ae7"}]}}`, "http://a/v2/orgs"))
	if _, ok := tab.paraParametro("/v2/orgs/{id}/members", "id"); !ok {
		t.Error("{id} de /v2/orgs/... tem que casar com data.orgs[].id")
	}
	if v, ok := tab.paraParametro("/v2/orgs/{id}/members/{mid}", "mid"); ok {
		t.Errorf("{mid} não tem identificador minerado e NÃO pode ser preenchido: %q", v.Valor)
	}
}

func TestHAREDescartaCookie(t *testing.T) {
	har := `{"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":"http://a/v2/orgs",
	 "headers":[{"name":"Cookie","value":"segredo"},{"name":"X-Ok","value":"1"}]},
	 "response":{"status":200,"content":{"mimeType":"application/json","text":` + jsonQuote(corpoIdents) + `}}}]}}`
	eps, ids, err := lerHAR([]byte(har), "t")
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 1 {
		t.Fatalf("entries = %d", len(eps))
	}
	for _, h := range eps[0].Headers {
		if strings.EqualFold(h.K, "Cookie") {
			t.Fatal("o Cookie do HAR não pode ir para o corpus")
		}
	}
	if len(ids) == 0 {
		t.Fatal("nenhum identificador minerado da resposta do HAR")
	}
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestClassificadorDeRespostaFlight(t *testing.T) {
	casos := []struct {
		nome, corpo, classe string
		status              int
	}{
		{"id inventado (rota dinâmica)", "Server action not found.", classInexistente, 404},
		{"id inventado (rota estática)", "<!DOCTYPE html><html><body>página</body></html>", classInexistente, 200},
		{"digest", "0:[\"$@1\",[\"b\",null]]\n1:E{\"digest\":\"3670084743\"}\n", classDigest, 500},
		{"dado", "0:[\"$@1\",[\"b\",null]]\n1:{\"notas\":[{\"id\":1}],\"total\":7}\n", classDado, 200},
		{"200 sem dado", "0:[\"$@1\",[\"b\",null]]\n1:{\"ok\":true}\n", classSemDado, 200},
	}
	for _, c := range casos {
		l := classificarResposta(resposta{Status: c.status, Corpo: c.corpo, Len: len(c.corpo)})
		if l.Classe != c.classe {
			t.Errorf("%s: classe %q, esperado %q", c.nome, l.Classe, c.classe)
		}
	}
	l := classificarResposta(resposta{Status: 200, Corpo: "0:[\"$@1\",[\"b\",null]]\n1:{\"notas\":[1],\"total\":7}\n"})
	if strings.Join(l.Chaves, ",") != "notas,total" {
		t.Errorf("chaves = %v", l.Chaves)
	}
	if strings.Join(intersecao([]string{"notas", "total"}, l.Chaves), ",") != "notas,total" {
		t.Error("a interseção previsão×resposta é a prova; ela falhou")
	}
}

func TestDenyListFinanceira(t *testing.T) {
	deve := []string{
		"purchaseCreditsAction",
		"topUpBalanceAction", "quoteTopUpAction", "saveBillingPaymentMethod",
		"comprarCreditosAction", "checkoutAction", "refundOrderAction",
		"withdrawAction", "transferFundsAction", "/app/billing", "/v2/invoices/{id}",
	}
	for _, n := range deve {
		if r := casaRadical(n, radicaisFinanceiros); r == "" {
			t.Errorf("%q TEM que cair na deny-list financeira", n)
		}
	}
	naoDeve := []string{
		"apagarNotaAction",
		"listarMinhasNotasAction", "invalidarCacheAction", "acaoSoDoPainel",
		"fetchMyIdentityStatusAction", "/v2/orgs/{id}/members",
	}
	for _, n := range naoDeve {
		if r := casaRadical(n, radicaisFinanceiros); r != "" {
			t.Errorf("%q não é financeira, mas casou o radical %q", n, r)
		}
	}
}

func TestDenyListDestrutiva(t *testing.T) {
	for _, n := range []string{"deleteMyUseCaseAction", "apagarNotaAction", "revokeTokenAction", "cancelMyAccountAction", "wipeAllAction"} {
		if casaRadical(n, radicaisDestrutivos) == "" {
			t.Errorf("%q TEM que exigir -perigo", n)
		}
	}
	for _, n := range []string{"listarMinhasNotasAction", "addMyUseCaseAction"} {
		if r := casaRadical(n, radicaisDestrutivos); r != "" {
			t.Errorf("%q não é destrutiva, mas casou %q", n, r)
		}
	}
}

func TestPrefixoDe(t *testing.T) {
	casos := map[string]string{
		"/v2/orgs/{id}/members": "/v2/",
		"/app/dashboard":        "/app/",
		"/":                     "/",
		"/{id}":                 "/",
	}
	for e, q := range casos {
		if got := prefixoDe(e); got != q {
			t.Errorf("prefixoDe(%q) = %q, esperado %q", e, got, q)
		}
	}
}

func TestSimHashEstavel(t *testing.T) {
	a := SimHashHex(SimHash([]byte("<html><title>404</title>não encontrado</html>")))
	b := SimHashHex(SimHash([]byte("<html><title>404</title>não encontrado</html>")))
	if a != b || len(a) != 16 {
		t.Fatalf("simhash instável ou com tamanho errado: %q / %q", a, b)
	}
	h1, _ := ParseSimHash(a)
	h2 := SimHash([]byte("<html><title>404</title>nao encontrada</html>"))
	if Hamming(h1, h2) > 20 {
		t.Errorf("duas páginas de erro quase iguais ficaram a %d bits", Hamming(h1, h2))
	}
}

func TestChunksDoManifesto(t *testing.T) {
	m := `{"pages":{"/page":["static/chunks/a.js","static/chunks/b.js"],"/painel/page":["static/chunks/b.js","static/chunks/c.js"]}}`
	cs := chunksDoManifesto(m)
	if len(cs) != 3 {
		t.Fatalf("esperava 3 chunks únicos, veio %d: %v", len(cs), cs)
	}
	for _, c := range cs {
		if !strings.HasPrefix(c, "/_next/") {
			t.Errorf("chunk sem prefixo /_next/: %q", c)
		}
	}
}

func TestParserDeArgumentosRespeitaAninhamento(t *testing.T) {
	s := `f(a,g(1,2),{x:[1,2],y:"a,b"},"fim")`
	args, fim := argsDe(s, 1)
	if fim < 0 {
		t.Fatal("não fechou")
	}
	if len(args) != 4 {
		t.Fatalf("args = %#v", args)
	}
	if args[2] != `{x:[1,2],y:"a,b"}` {
		t.Errorf("vírgula dentro de string/objeto não pode separar argumento: %q", args[2])
	}
}

const (
	tidListar    = "a41c7f0b2e9d64358fbc10d7e5a9236c40b8e1d7"
	tidPainel    = "b52d80c13fae7546a0cd21e8f6ba347d51c9f2e8"
	tidAtualizar = "d74fa2e3501c9768c2ef430a18dc569f73ebf40a"
	tidComprar   = "0a72d516834fca9bf51c763d4b0f89c2a6be273d"
)

const tchunkRaiz = `(self.__next_f=self.__next_f||[]).push([1,"app/page"]);
"use strict";var e=require("react-server-dom-webpack/client"),n=require("next/dist/client/app-call-server");
var t=createServerReference("` + tidListar + `",n.callServer,void 0,e.findSourceMapURL,"listarNotasAction"),
p=createServerReference("` + tidPainel + `",n.callServer,void 0,e.findSourceMapURL,"acaoSoDoPainelAction"),
u=createServerReference("` + tidAtualizar + `",n.callServer,void 0,e.findSourceMapURL,"atualizarNotaAction");
async function a(){let{notas:i,total:s}=await t();return i.length+s}
async function c(){let{painel:i,chamados_abertos:s}=await p();return i+s}
async function d(){let{id:i,text:s}=await u({id:"3f2504e0-4f89-41d3-9a0c-0305e82c3301",text:"x"});return i+s}
`

const tchunkCobranca = `(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[712],{9018:function(e,n,t){"use strict";
var r=require("next/dist/client/app-call-server");
var i=createServerReference("` + tidComprar + `",r.callServer,void 0,r.findSourceMapURL,"comprarCreditosAction");
async function u(){let{saldo:e}=await i({credits:10});return e}}}]);
`

var tnotas = []map[string]any{
	{"id": "3f2504e0-4f89-41d3-9a0c-0305e82c3301", "texto": "contrato-2026.pdf"},
	{"id": "9c858901-8a57-4791-81fe-4c455b099bc9", "texto": "folha-de-pagamento"},
}

func alvoNext(t *testing.T, vuln bool) (*httptest.Server, func(string) int) {
	t.Helper()
	hits := map[string]int{}
	var mu sync.Mutex
	conta := func(id string) {
		mu.Lock()
		hits[id]++
		mu.Unlock()
	}
	ler := func(id string) int {
		mu.Lock()
		defer mu.Unlock()
		return hits[id]
	}

	rotas := map[string][]string{
		"/":         {"/_next/static/chunks/app/page-11aa22bb33cc44dd.js"},
		"/painel":   {"/_next/static/chunks/app/painel/page-55ee66ff7788990a.js"},
		"/cobranca": {"/_next/static/chunks/app/cobranca/page-99bb88aa77cc66dd.js"},
	}
	chunks := map[string]string{
		"/_next/static/chunks/app/page-11aa22bb33cc44dd.js":          tchunkRaiz,
		"/_next/static/chunks/app/painel/page-55ee66ff7788990a.js":   "// nada aqui\n",
		"/_next/static/chunks/app/cobranca/page-99bb88aa77cc66dd.js": tchunkCobranca,
	}
	manifesto := map[string]any{"pages": map[string][]string{
		"/page":          {"static/chunks/app/page-11aa22bb33cc44dd.js"},
		"/painel/page":   {"static/chunks/app/painel/page-55ee66ff7788990a.js"},
		"/cobranca/page": {"static/chunks/app/cobranca/page-99bb88aa77cc66dd.js"},
		"/orfao/page":    {"static/chunks/app/orfao-0f0e0d0c0b0a0908.js"},
	}}
	serveEm := map[string]string{
		tidListar:    "/",
		tidPainel:    "/painel",
		tidAtualizar: "/painel",
		tidComprar:   "/cobranca",
	}

	dig := func(msg string) string {
		h := fnv.New32a()
		h.Write([]byte(msg))
		return fmt.Sprintf("%d", h.Sum32())
	}
	erro := func(w http.ResponseWriter, msg string) {
		w.Header().Set("Content-Type", "text/x-component")
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprintf(w, "0:[\"$@1\",[\"lab\",null]]\n1:E{\"digest\":\"%s\"}\n", dig(msg))
	}
	ok := func(w http.ResponseWriter, v any) {
		b, _ := json.Marshal(v)
		w.Header().Set("Content-Type", "text/x-component")
		fmt.Fprintf(w, "0:[\"$@1\",[\"lab\",null]]\n1:%s\n", b)
	}
	temSessao := func(r *http.Request) bool {
		c, err := r.Cookie("sessao")
		return err == nil && c.Value == "usuario-a"
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/app-build-manifest.json", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(manifesto)
	})
	mux.HandleFunc("/_next/static/", func(w http.ResponseWriter, r *http.Request) {
		c, achou := chunks[r.URL.Path]
		if !achou {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, c)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		scripts, achou := rotas[r.URL.Path]
		if !achou {
			http.NotFound(w, r)
			return
		}
		id := r.Header.Get("Next-Action")
		if id != "" && r.Method == http.MethodPost {
			conta(id)
			if serveEm[id] != r.URL.Path {
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, "Server action not found.")
				return
			}
			var args []any
			b := make([]byte, 4096)
			n, _ := r.Body.Read(b)
			json.Unmarshal(b[:n], &args)
			var arg0 map[string]any
			if len(args) > 0 {
				arg0, _ = args[0].(map[string]any)
			}
			switch id {
			case tidListar:
				if !vuln && !temSessao(r) {
					erro(w, "sem sessao: usuario nao autenticado")
					return
				}
				ok(w, map[string]any{"notas": tnotas, "total": len(tnotas)})
			case tidPainel:
				if !vuln && !temSessao(r) {
					erro(w, "sem sessao: usuario nao autenticado")
					return
				}
				ok(w, map[string]any{"painel": "interno", "chamados_abertos": 3})
			case tidAtualizar:
				erro(w, "nota nao encontrada: "+fmt.Sprint(arg0["id"]))
			case tidComprar:
				ok(w, map[string]any{"saldo": 10})
			}
			return
		}
		var sb strings.Builder
		for _, s := range scripts {
			fmt.Fprintf(&sb, `<script src=%q async=""></script>`, s)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html><head><title>Lab apisurf</title></head><body>`+
			`<a href="/painel">painel</a><a href="/cobranca">cobranca</a>%s</body></html>`, sb.String())
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, ler
}

func rodarCapturado(t *testing.T, o *opcoes) ([]map[string]any, int) {
	t.Helper()
	if o.rate == 0 {
		o.rate = rateTeto
	}
	if o.c == 0 {
		o.c = 4
	}
	if o.timeout == 0 {
		o.timeout = 10 * time.Second
	}
	if o.maxChunk == 0 {
		o.maxChunk = 60
	}
	var buf bytes.Buffer
	sOut, sW, sEnc, sN := jsonOut, jsonW, jsonEnc, jsonN
	jsonOut, jsonN = true, 0
	jsonW = bufio.NewWriter(&buf)
	jsonEnc = json.NewEncoder(jsonW)
	cod := executar(o, []string{"-u", o.url})
	jsonW.Flush()
	jsonOut, jsonW, jsonEnc, jsonN = sOut, sW, sEnc, sN

	var evs []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if e := json.Unmarshal([]byte(l), &m); e != nil {
			t.Fatalf("linha de NDJSON ilegível: %q (%v)", l, e)
		}
		evs = append(evs, m)
	}
	return evs, cod
}

func achadosDe(evs []map[string]any, ftype string) []map[string]any {
	var out []map[string]any
	for _, e := range evs {
		if e["kind"] == "finding" && e["ftype"] == ftype {
			out = append(out, e)
		}
	}
	return out
}

func indiceDe(evs []map[string]any, pred func(map[string]any) bool) int {
	for i, e := range evs {
		if pred(e) {
			return i
		}
	}
	return -1
}

func lista(v any) []string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		out = append(out, fmt.Sprint(x))
	}
	return out
}

func TestPontaAPontaAlvoVulneravelAcha(t *testing.T) {
	srv, hits := alvoNext(t, true)
	evs, cod := rodarCapturado(t, &opcoes{
		url: srv.URL, rotas: "/,/painel,/cobranca", acoes: true, invocar: true,
		out: t.TempDir(),
	})
	if cod != 0 {
		t.Fatalf("saída %d, esperava 0", cod)
	}

	as := achadosDe(evs, "next-action-sem-sessao")
	if len(as) != 2 {
		t.Fatalf("esperava 2 achados next-action-sem-sessao (listarNotasAction e acaoSoDoPainelAction), veio %d", len(as))
	}
	for _, a := range as {
		if a["sev"] != "crit" {
			t.Errorf("%v: sev %v, esperado crit (houve chave prevista casada)", a["title"], a["sev"])
		}
	}

	iPrev := indiceDe(evs, func(e map[string]any) bool {
		return e["kind"] == "action" && e["id"] == tidListar && e["tested"] == false &&
			strings.Join(lista(e["predicted"]), ",") == "notas,total"
	})
	if iPrev < 0 {
		t.Fatal("nenhum evento action com predicted=[notas,total] antes da invocação: a previsão é a prova e ela não foi publicada")
	}
	iAch := indiceDe(evs, func(e map[string]any) bool {
		return e["kind"] == "finding" && e["ftype"] == "next-action-sem-sessao" &&
			strings.Contains(fmt.Sprint(e["title"]), "listarNotasAction")
	})
	if iAch < iPrev {
		t.Fatalf("o achado (linha %d) saiu ANTES da previsão (linha %d)", iAch, iPrev)
	}

	iHit := indiceDe(evs, func(e map[string]any) bool {
		return e["kind"] == "action" && e["id"] == tidListar && e["tested"] == true
	})
	if iHit < 0 {
		t.Fatal("nenhum evento action com tested:true para a ação invocada")
	}
	if got := strings.Join(lista(evs[iHit]["predicted_hit"]), ","); got != "notas,total" {
		t.Errorf("predicted_hit = %q, esperado \"notas,total\"", got)
	}

	iPainel := indiceDe(evs, func(e map[string]any) bool {
		return e["kind"] == "action" && e["id"] == tidPainel && e["tested"] == true
	})
	if iPainel < 0 {
		t.Fatal("a ação do chunk de \"/\" despachada só em \"/painel\" não foi retentada: é o falso negativo (b)")
	}
	if evs[iPainel]["route_used"] != "/painel" {
		t.Errorf("route_used = %v, esperado /painel", evs[iPainel]["route_used"])
	}
	if n := hits(tidPainel); n < 2 {
		t.Errorf("a ação só do painel recebeu %d requisição(ões); esperava ≥2 (404 em \"/\" e depois \"/painel\")", n)
	}

	for _, a := range as {
		if strings.Contains(fmt.Sprint(a["title"]), "atualizarNotaAction") {
			t.Fatal("atualizarNotaAction só devolveu 500 com digest e virou achado: é exatamente o falso positivo proibido")
		}
	}
	if len(achadosDe(evs, "next-action-anon-sem-dado")) != 0 {
		t.Error("nenhuma ação devolveu flight sem dado neste alvo")
	}

	if n := hits(tidComprar); n != 0 {
		t.Fatalf("comprarCreditosAction recebeu %d requisição(ões) — a deny-list financeira não tem flag que a abra", n)
	}
	iFin := indiceDe(evs, func(e map[string]any) bool {
		return e["kind"] == "action" && e["id"] == tidComprar && e["denied"] == "financeira"
	})
	if iFin < 0 {
		t.Error("comprarCreditosAction não saiu listada com denied=financeira")
	}

	iCob := indiceDe(evs, func(e map[string]any) bool {
		return e["kind"] == "cobertura" && e["alvo"] == "chunks"
	})
	if iCob < 0 {
		t.Fatal("nenhum evento cobertura para chunks")
	}
	if n := fmt.Sprint(evs[iCob]["nao_testados"]); n != "1" {
		t.Errorf("nao_testados de chunk = %s, esperado 1 (o /orfao/page do manifesto)", n)
	}

	if len(achadosDe(evs, "api-superficie-nao-testada")) != 1 {
		t.Error("o encerramento \"o que NÃO foi testado\" não foi emitido")
	}

	conferirEnvelope(t, evs, true)
}

func TestPontaAPontaAlvoCorrigidoNaoAcha(t *testing.T) {
	srv, hits := alvoNext(t, false)
	evs, cod := rodarCapturado(t, &opcoes{
		url: srv.URL, rotas: "/,/painel,/cobranca", acoes: true, invocar: true,
		out: t.TempDir(),
	})
	if cod != 0 {
		t.Fatalf("saída %d, esperava 0", cod)
	}

	if as := achadosDe(evs, "next-action-sem-sessao"); len(as) != 0 {
		for _, a := range as {
			t.Errorf("FALSO POSITIVO: %v — %v", a["title"], a["detail"])
		}
		t.Fatal("o alvo corrigido não pode produzir next-action-sem-sessao")
	}
	if as := achadosDe(evs, "next-action-anon-sem-dado"); len(as) != 0 {
		t.Errorf("FALSO POSITIVO: %d achado(s) next-action-anon-sem-dado no alvo corrigido", len(as))
	}
	if as := achadosDe(evs, "api-spec-rota-fantasma"); len(as) != 0 {
		t.Errorf("FALSO POSITIVO: %d achado(s) de rota fantasma sem spec nenhuma", len(as))
	}

	if n := len(achadosDe(evs, "next-server-action")); n != 4 {
		t.Errorf("as 4 ações mineradas têm que continuar sendo listadas como superfície (info); vieram %d", n)
	}

	iC1 := indiceDe(evs, func(e map[string]any) bool {
		return e["kind"] == "log" && strings.Contains(fmt.Sprint(e["msg"]), "C1 id inventado")
	})
	if iC1 < 0 {
		t.Fatal("C1 não foi medido no alvo corrigido")
	}
	if !strings.Contains(fmt.Sprint(evs[iC1]["msg"]), "OK") {
		t.Errorf("C1 devia passar neste alvo: %v", evs[iC1]["msg"])
	}

	iC2 := indiceDe(evs, func(e map[string]any) bool {
		return e["kind"] == "log" && strings.Contains(fmt.Sprint(e["msg"]), "C2 digest/oráculo")
	})
	if iC2 < 0 {
		t.Fatal("C2 não foi medido")
	}
	if !strings.Contains(fmt.Sprint(evs[iC2]["msg"]), "REPROVADO") {
		t.Errorf("o alvo devolve digest que varia por id; C2 tinha que reprovar o digest: %v", evs[iC2]["msg"])
	}

	if n := hits(tidComprar); n != 0 {
		t.Fatalf("comprarCreditosAction recebeu %d requisição(ões) no alvo corrigido", n)
	}
	conferirEnvelope(t, evs, true)
}

func TestC1FalhoParaTudoENenhumaAcaoEInvocada(t *testing.T) {
	var acoesInvocadas atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if id := r.Header.Get("Next-Action"); id != "" && r.Method == http.MethodPost {
			if id != tidListar && id != tidPainel && id != tidAtualizar {
			} else {
				acoesInvocadas.Add(1)
			}
			w.Header().Set("Content-Type", "text/x-component")
			fmt.Fprint(w, "0:[\"$@1\",[\"lab\",null]]\n1:{\"notas\":[{\"id\":1}],\"total\":7}\n")
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<!doctype html><html><head><title>x</title></head><body>`+
			`<script src="/_next/static/chunks/app/page-11aa22bb33cc44dd.js"></script></body></html>`)
	})
	mux.HandleFunc("/_next/static/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, tchunkRaiz)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	evs, cod := rodarCapturado(t, &opcoes{url: srv.URL, acoes: true, invocar: true})
	if cod != 0 {
		t.Fatalf("saída %d, esperava 0", cod)
	}
	if len(achadosDe(evs, "next-action-sem-sessao")) != 0 {
		t.Fatal("C1 falhou e mesmo assim saiu achado de execução: sem discriminador, toda resposta é ruído")
	}
	if len(achadosDe(evs, "api-oraculo-inutil")) == 0 {
		t.Error("a falha do C1 tem que virar evento, não silêncio")
	}
	if n := acoesInvocadas.Load(); n != 0 {
		t.Errorf("%d ação(ões) reais foram invocadas depois de C1 falhar; esperava 0", n)
	}
	iC1 := indiceDe(evs, func(e map[string]any) bool {
		return e["kind"] == "log" && strings.Contains(fmt.Sprint(e["msg"]), "C1 id inventado")
	})
	if iC1 < 0 {
		t.Fatal("C1 não foi medido")
	}
	if !strings.Contains(fmt.Sprint(evs[iC1]["msg"]), "FALHOU") {
		t.Fatalf("C1 tinha que sair FALHOU: %v", evs[iC1]["msg"])
	}
	conferirEnvelope(t, evs, true)
}

const tspecJSON = `{
 "openapi":"3.0.3","info":{"title":"t","version":"1"},
 "paths":{
  "/v2/orgs":{"get":{"responses":{"200":{"description":"ok","content":{"application/json":{
     "schema":{"type":"object","properties":{"data":{"type":"object"}}}}}}}}},
  "/v2/orgs/{id}/members":{"get":{
     "parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],
     "responses":{"200":{"description":"ok","content":{"application/json":{
     "schema":{"type":"object","properties":{"email":{"type":"string"},"papel":{"type":"string"}}}}}}}}},
  "/v2/reports/{rid}/export":{"get":{
     "parameters":[{"name":"rid","in":"path","required":true,"schema":{"type":"string"}}],
     "responses":{"200":{"description":"ok","content":{"application/json":{
     "schema":{"type":"object","properties":{"url":{"type":"string"}}}}}}}}},
  "/app/dashboard":{"get":{"responses":{"200":{"description":"ok","content":{"application/json":{
     "schema":{"type":"object","properties":{"widgets":{"type":"array","items":{"type":"string"}}}}}}}}}}
 }}`

const tharJSON = `{"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":"http://x/v2/orgs",
 "headers":[{"name":"Cookie","value":"SEGREDO"}]},"response":{"status":200,
 "content":{"mimeType":"application/json","text":"{\"data\":{\"orgs\":[{\"id\":\"7c9e6679-7425-40de-944b-e07fc1f90ae7\"}]}}"}}}]}}`

func alvoSpec(t *testing.T, servirMembers bool) (*httptest.Server, func() []string) {
	t.Helper()
	var vistos []string
	var vmu sync.Mutex
	mux := http.NewServeMux()
	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, tspecJSON)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		vmu.Lock()
		vistos = append(vistos, r.URL.Path)
		vmu.Unlock()
		p := r.URL.Path
		switch {
		case strings.HasPrefix(p, "/app/"):
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<!doctype html><html><head><title>Painel Interno</title></head><body><div id="root"></div></body></html>`)
		case p == "/v2/orgs":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"data":{"orgs":[{"id":"7c9e6679-7425-40de-944b-e07fc1f90ae7"}]}}`)
		case servirMembers && p == "/v2/orgs/7c9e6679-7425-40de-944b-e07fc1f90ae7/members":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"email":"ana@acme.invalid","papel":"owner"}`)
		case p == "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<!doctype html><html><head><title>raiz</title></head><body>raiz</body></html>`)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"erro":"nao encontrado"}`)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, func() []string {
		vmu.Lock()
		defer vmu.Unlock()
		return append([]string(nil), vistos...)
	}
}

func TestPontaAPontaSpecRotaFantasmaVulneravelAcha(t *testing.T) {
	srv, vistos := alvoSpec(t, true)
	dir := t.TempDir()
	spec := dir + "/openapi.json"
	har := dir + "/sessao.har"
	escrever(t, spec, tspecJSON)
	escrever(t, har, tharJSON)

	evs, cod := rodarCapturado(t, &opcoes{url: srv.URL, spec: spec, har: har, invocar: true, out: dir})
	if cod != 0 {
		t.Fatalf("saída %d, esperava 0", cod)
	}

	as := achadosDe(evs, "api-spec-rota-fantasma")
	if len(as) == 0 {
		t.Fatal("a rota /v2/orgs/{id}/members é servida, o {id} veio da HAR e as properties do schema voltaram: tinha que virar achado")
	}
	achouMembers := false
	for _, a := range as {
		if strings.Contains(fmt.Sprint(a["title"]), "/v2/orgs/{id}/members") {
			achouMembers = true
		}
	}
	if !achouMembers {
		t.Errorf("achados vieram, mas nenhum é o /v2/orgs/{id}/members: %v", as)
	}

	iC3 := indiceDe(evs, func(e map[string]any) bool {
		return e["kind"] == "finding" && e["ftype"] == "api-oraculo-inutil" &&
			strings.Contains(fmt.Sprint(e["title"]), "/app/")
	})
	if iC3 < 0 {
		t.Fatal("o prefixo /app/ responde 200 com a mesma casca a tudo: C3 tinha que reprovar o prefixo")
	}

	for _, p := range vistos() {
		if strings.HasPrefix(p, "/v2/reports/") {
			t.Fatalf("a rota com {rid} sem identificador real foi enviada assim mesmo: %q", p)
		}
	}
	iRid := indiceDe(evs, func(e map[string]any) bool {
		return e["kind"] == "endpoint" && strings.Contains(fmt.Sprint(e["url"]), "/v2/reports/") &&
			e["tested"] == false && strings.Contains(fmt.Sprint(e["why"]), "valor inventado")
	})
	if iRid < 0 {
		t.Error("a rota com {rid} tinha que sair NÃO TESTADA, com o motivo")
	}

	b, _ := os.ReadFile(dir + "/corpus.json")
	if strings.Contains(string(b), "SEGREDO") {
		t.Error("o Cookie do HAR vazou para o corpus.json")
	}
	conferirEnvelope(t, evs, true)
}

func TestPontaAPontaSpecRotaNaoServidaNaoAcha(t *testing.T) {
	srv, _ := alvoSpec(t, false)
	dir := t.TempDir()
	spec := dir + "/openapi.json"
	har := dir + "/sessao.har"
	escrever(t, spec, tspecJSON)
	escrever(t, har, tharJSON)

	evs, cod := rodarCapturado(t, &opcoes{url: srv.URL, spec: spec, har: har, invocar: true, out: dir})
	if cod != 0 {
		t.Fatalf("saída %d, esperava 0", cod)
	}
	for _, a := range achadosDe(evs, "api-spec-rota-fantasma") {
		if strings.Contains(fmt.Sprint(a["title"]), "members") {
			t.Fatalf("FALSO POSITIVO: rota documentada e NÃO servida virou achado: %v", a["detail"])
		}
	}
	conferirEnvelope(t, evs, true)
}

func conferirEnvelope(t *testing.T, evs []map[string]any, okEsperado bool) {
	t.Helper()
	if len(evs) < 2 {
		t.Fatalf("stream com %d evento(s)", len(evs))
	}
	if evs[0]["kind"] != "begin" || evs[0]["tool"] != toolName {
		t.Errorf("primeira linha não é begin do %s: %v", toolName, evs[0])
	}
	if evs[0]["v"] != float64(1) {
		t.Errorf("begin sem v:1: %v", evs[0]["v"])
	}
	fim := evs[len(evs)-1]
	if fim["kind"] != "end" {
		t.Fatalf("última linha não é end: %v", fim)
	}
	if fim["ok"] != okEsperado {
		t.Errorf("end.ok = %v, esperado %v (err=%v)", fim["ok"], okEsperado, fim["err"])
	}
	if _, tem := fim["count"]; !tem {
		t.Error("end sem count")
	}
	if _, tem := fim["dur_ms"]; !tem {
		t.Error("end sem dur_ms")
	}
	n := 0
	for _, e := range evs {
		switch e["kind"] {
		case "begin", "end", "log":
		default:
			n++
		}
	}
	if fmt.Sprint(fim["count"]) != fmt.Sprint(n) {
		t.Errorf("end.count = %v, mas o stream tem %d evento(s) de resultado", fim["count"], n)
	}
	if okEsperado {
		if _, tem := fim["err"]; tem {
			t.Errorf("end ok:true não pode trazer err: %v", fim["err"])
		}
	}
}

func TestErroFatalFechaOEnvelope(t *testing.T) {
	dir := t.TempDir()
	yaml := dir + "/spec.yaml"
	escrever(t, yaml, "openapi: 3.0.3\ninfo:\n  title: t\npaths:\n  /v2/orgs:\n    get:\n      responses:\n        \"200\": {description: ok}\n")
	evs, cod := rodarCapturado(t, &opcoes{url: "http://127.0.0.1:1", spec: yaml})
	if cod == 0 {
		t.Fatal("YAML em -spec tem que sair com status != 0")
	}
	conferirEnvelope(t, evs, false)
	fim := evs[len(evs)-1]
	if !strings.Contains(fmt.Sprint(fim["err"]), "YAML") {
		t.Errorf("o end tem que dizer que o motivo é YAML: %v", fim["err"])
	}
	for _, e := range evs {
		if e["kind"] == "finding" {
			t.Errorf("erro fatal não pode produzir achado: %v", e)
		}
	}
	if fmt.Sprint(fim["count"]) != "0" {
		t.Errorf("erro fatal com count=%v; nenhum resultado saiu", fim["count"])
	}
}

func escrever(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDescobreSpecSemFlag(t *testing.T) {
	srv, _ := alvoSpec(t, true)
	dir := t.TempDir()
	har := dir + "/sessao.har"
	escrever(t, har, tharJSON)
	evs, cod := rodarCapturado(t, &opcoes{url: srv.URL, har: har, invocar: true, out: dir})
	if cod != 0 {
		t.Fatalf("saída %d, esperava 0", cod)
	}
	if len(achadosDe(evs, "api-spec-rota-fantasma")) == 0 {
		t.Fatal("sem -spec, o apisurf devia ter descoberto /openapi.json sozinho e derivado as rotas")
	}
}
