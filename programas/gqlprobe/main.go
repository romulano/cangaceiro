package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	versao     = "1.0"
	ferramenta = "gqlprobe"
)

var (
	usaJSON bool
	saida   = bufio.NewWriter(os.Stdout)
	mu      sync.Mutex
	nEvent  int
)

func emite(ev map[string]any) {
	if !usaJSON {
		return
	}
	ev["tool"] = ferramenta
	mu.Lock()
	defer mu.Unlock()
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	saida.Write(b)
	saida.WriteByte('\n')
	saida.Flush()
	if k, _ := ev["kind"].(string); k != "begin" && k != "end" && k != "log" {
		nEvent++
	}
}

func humano(f string, a ...any) {
	if usaJSON {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	fmt.Fprintf(saida, f, a...)
	saida.Flush()
}

func aviso(f string, a ...any) { fmt.Fprintf(os.Stderr, f, a...) }

func uso() {
	fmt.Fprintf(os.Stderr, `gqlprobe %s — descobre o endpoint GraphQL, introspecta e mapeia os pontos de ataque

Um alvo GraphQL esconde a API inteira atrás de um POST só: fuzzar diretório não
acha nada. Este programa procura o endpoint, roda a introspecção, imprime o
schema em forma legível e marca os campos que merecem teste (argumento String =
candidato a injeção; retorno com e-mail/senha/documento = candidato a exposição).
Também sonda, sem tocar em dado (só {__typename}), duas propriedades do
endpoint: se aceita LOTE por array (burla rate-limit/lockout, habilita brute-force
de OTP/senha) e se executa a consulta por GET ou content-type simples (CSRF).

USO
  gqlprobe -u <url-base-ou-endpoint> [opções]

OPÇÕES
  -u <url>        base (http://alvo) ou endpoint pronto (http://alvo/graphql)
  -p <caminhos>   caminhos a tentar quando -u é base
                  (padrão: /graphql,/api/graphql,/v1/graphql,/query,/gql,/graphql/v1,/api/gql,/index.php?graphql)
  -H "K: V"       header extra; repetível (ex.: autenticação)
  -b <cookies>    header Cookie pronto
  -q <consulta>   roda ESTA consulta e imprime a resposta (pula a introspecção)
  -probe <campo>  injeta uma aspa no primeiro argumento String de <campo> e mostra o erro
  -aspa           injeta uma aspa em TODOS os campos com argumento String (oráculo de erro)
  -t <n>          simultâneas no -aspa                          (padrão: 6)
  -timeout <dur>  por requisição                                (padrão: 20s)
  -json           NDJSON em stdout (contrato de ../EVENTOS.md)
  -h              esta ajuda

EXEMPLOS
  gqlprobe -u http://172.20.8.70                       # acha /graphql e introspecta
  gqlprobe -u http://alvo/graphql -aspa                # procura injeção em todo campo String
  gqlprobe -u http://alvo/graphql -q 'query{__typename}'
  gqlprobe -u http://alvo -json | jq -c 'select(.kind=="finding")'
`, versao)
}

type tipoRef struct {
	Name   string   `json:"name"`
	Kind   string   `json:"kind"`
	OfType *tipoRef `json:"ofType"`
}

func (t *tipoRef) nome() string {
	for t != nil {
		if t.Name != "" {
			return t.Name
		}
		t = t.OfType
	}
	return "?"
}

type campo struct {
	Name string `json:"name"`
	Args []struct {
		Name string   `json:"name"`
		Type *tipoRef `json:"type"`
	} `json:"args"`
	Type *tipoRef `json:"type"`
}

type tipoIntro struct {
	Name   string  `json:"name"`
	Kind   string  `json:"kind"`
	Fields []campo `json:"fields"`
}

type schema struct {
	QueryType    struct{ Name string }  `json:"queryType"`
	MutationType *struct{ Name string } `json:"mutationType"`
	Types        []tipoIntro            `json:"types"`
}

const consultaIntrospeccao = `{__schema{queryType{name} mutationType{name} types{name kind fields{name args{name type{name kind ofType{name kind ofType{name}}}} type{name kind ofType{name kind ofType{name}}}}}}}`

var sensiveis = []string{"password", "senha", "document", "cpf", "token", "secret",
	"apikey", "api_key", "hash", "email", "ssn", "salary", "isadmin", "is_admin", "role", "flag"}

func pareceSensivel(nome string) bool {
	n := strings.ToLower(strings.ReplaceAll(nome, "_", ""))
	for _, s := range sensiveis {
		if n == strings.ReplaceAll(s, "_", "") {
			return true
		}
	}
	return false
}

type cliente struct {
	http    *http.Client
	headers []string
	cookie  string
}

func (c *cliente) executa(ctx context.Context, url, q string) ([]byte, int, error) {
	corpo, _ := json.Marshal(map[string]string{"query": q})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(corpo))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", ferramenta+"/"+versao)
	if c.cookie != "" {
		req.Header.Set("Cookie", c.cookie)
	}
	for _, h := range c.headers {
		if k, v, ok := strings.Cut(h, ":"); ok {
			req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	return b, resp.StatusCode, err
}

func achaEndpoint(ctx context.Context, c *cliente, base string, caminhos []string) (string, error) {
	if strings.Contains(base, "graphql") || strings.Contains(base, "/query") || strings.Contains(base, "/gql") {
		if _, _, err := c.executa(ctx, base, `{__typename}`); err == nil {
			return base, nil
		}
	}
	base = strings.TrimRight(base, "/")
	var ultimo string
	for _, p := range caminhos {
		u := base + p
		b, st, err := c.executa(ctx, u, `{__typename}`)
		if err != nil {
			continue
		}
		var env struct {
			Data   map[string]any   `json:"data"`
			Errors []map[string]any `json:"errors"`
		}
		if json.Unmarshal(b, &env) == nil && (env.Data != nil || env.Errors != nil) {
			emite(map[string]any{"kind": "http", "url": u, "status": st, "len": len(b), "method": "POST"})
			return u, nil
		}
		ultimo = fmt.Sprintf("%s -> HTTP %d (%d B, não é GraphQL)", u, st, len(b))
	}
	return "", fmt.Errorf("nenhum endpoint GraphQL respondeu (última tentativa: %s)", ultimo)
}

func main() {
	fs := flag.NewFlagSet(ferramenta, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = uso
	var (
		fURL     = fs.String("u", "", "")
		fPaths   = fs.String("p", "/graphql,/api/graphql,/v1/graphql,/query,/gql,/graphql/v1,/api/gql", "")
		fCookie  = fs.String("b", "", "")
		fQuery   = fs.String("q", "", "")
		fProbe   = fs.String("probe", "", "")
		fAspa    = fs.Bool("aspa", false, "")
		fT       = fs.Int("t", 6, "")
		fTimeout = fs.Duration("timeout", 20*time.Second, "")
		fJSON    = fs.Bool("json", false, "")
		fHelp    = fs.Bool("h", false, "")
	)
	var headers multiFlag
	fs.Var(&headers, "H", "")
	if err := fs.Parse(os.Args[1:]); err != nil {
		uso()
		os.Exit(2)
	}
	if *fHelp || *fURL == "" {
		uso()
		if *fHelp {
			os.Exit(0)
		}
		os.Exit(2)
	}
	usaJSON = *fJSON
	defer saida.Flush()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	c := &cliente{
		http:    &http.Client{Timeout: *fTimeout},
		headers: headers,
		cookie:  *fCookie,
	}
	inicio := time.Now()
	emite(map[string]any{"kind": "begin", "v": 1, "argv": os.Args[1:], "start": inicio.UTC().Format(time.RFC3339)})

	fim := func(ok bool, err error) {
		ev := map[string]any{"kind": "end", "ok": ok, "count": nEvent, "dur_ms": int(time.Since(inicio).Milliseconds())}
		if err != nil {
			ev["err"] = err.Error()
		}
		emite(ev)
		saida.Flush()
		if !ok {
			if err != nil {
				aviso("erro: %v\n", err)
			}
			os.Exit(1)
		}
	}

	ep, err := achaEndpoint(ctx, c, *fURL, strings.Split(*fPaths, ","))
	if err != nil {
		fim(false, err)
	}
	humano("endpoint: %s\n", ep)

	if *fQuery != "" {
		b, st, err := c.executa(ctx, ep, *fQuery)
		if err != nil {
			fim(false, err)
		}
		humano("HTTP %d\n%s\n", st, string(b))
		emite(map[string]any{"kind": "loot", "path": ep, "preview": corta(string(b), 4000), "bytes": len(b)})
		fim(true, nil)
	}

	superficieExtra(ctx, c, ep)

	b, _, err := c.executa(ctx, ep, consultaIntrospeccao)
	if err != nil {
		fim(false, err)
	}
	var env struct {
		Data struct {
			Schema schema `json:"__schema"`
		} `json:"data"`
		Errors []map[string]any `json:"errors"`
	}
	if err := json.Unmarshal(b, &env); err != nil || env.Data.Schema.QueryType.Name == "" {
		humano("introspecção desabilitada ou recusada: %s\n", corta(string(b), 400))
		emite(map[string]any{"kind": "finding", "ftype": "graphql-introspection-off", "sev": "info",
			"title": "introspecção desabilitada", "url": ep,
			"detail": "o endpoint existe mas não devolveu __schema; tente adivinhação de campo, sugestão de erro (\"Did you mean\") ou uma versão antiga da API",
			"cmds":   []string{fmt.Sprintf(`curl -s %s -H 'Content-Type: application/json' -d '{"query":"{__typename}"}'`, ep)}})
		fim(true, nil)
	}

	s := env.Data.Schema
	emite(map[string]any{"kind": "finding", "ftype": "graphql-introspection", "sev": "med",
		"title": "introspecção GraphQL habilitada", "url": ep,
		"detail": fmt.Sprintf("%d tipos expostos; a superfície inteira da API é legível sem autenticação", len(s.Types)),
		"cmds":   []string{fmt.Sprintf(`curl -s %s -H 'Content-Type: application/json' -d '{"query":"%s"}'`, ep, consultaIntrospeccao)}})

	raiz := map[string]bool{s.QueryType.Name: true}
	if s.MutationType != nil {
		raiz[s.MutationType.Name] = true
	}

	var comArgString []string
	for _, t := range s.Types {
		if strings.HasPrefix(t.Name, "__") || len(t.Fields) == 0 {
			continue
		}
		if raiz[t.Name] {
			humano("\n== %s\n", t.Name)
			for _, f := range t.Fields {
				var args []string
				temStr := false
				for _, a := range f.Args {
					n := a.Type.nome()
					args = append(args, a.Name+": "+n)
					if n == "String" || n == "ID" {
						temStr = true
					}
				}
				marca := ""
				if temStr {
					marca = "   <- argumento String: candidato a injeção"
					comArgString = append(comArgString, t.Name+"."+f.Name)
				}
				humano("   %s(%s) -> %s%s\n", f.Name, strings.Join(args, ", "), f.Type.nome(), marca)
			}
			continue
		}
		var sens []string
		for _, f := range t.Fields {
			if pareceSensivel(f.Name) {
				sens = append(sens, f.Name)
			}
		}
		if len(sens) > 0 {
			sort.Strings(sens)
			humano("\n!! tipo %s expõe campo sensível: %s\n", t.Name, strings.Join(sens, ", "))
			emite(map[string]any{"kind": "finding", "ftype": "graphql-campo-sensivel", "sev": "high",
				"title": "tipo " + t.Name + " expõe " + strings.Join(sens, ", "), "url": ep, "alvo": t.Name,
				"detail": "campo sensível no schema: se alguma consulta serializar o objeto inteiro, o dado vaza para quem não deveria vê-lo (BOPLA / excessive data exposure)"})
		}
	}

	if len(comArgString) > 0 {
		humano("\ncampos com argumento String (teste de injeção): %s\n", strings.Join(comArgString, ", "))
		emite(map[string]any{"kind": "finding", "ftype": "graphql-arg-string", "sev": "low",
			"title": fmt.Sprintf("%d campo(s) com argumento String", len(comArgString)), "url": ep,
			"detail": "argumento String chega a alguma consulta no back-end; injetar uma aspa é o teste barato",
			"cmds":   []string{fmt.Sprintf("gqlprobe -u %s -aspa", ep)}})
	}

	if *fAspa || *fProbe != "" {
		testaAspa(ctx, c, ep, s, raiz, *fProbe, *fT)
	}
	fim(true, nil)
}

func testaAspa(ctx context.Context, c *cliente, ep string, s schema, raiz map[string]bool, so string, t int) {
	type alvo struct{ tipo, campoNome, arg string }
	var alvos []alvo
	for _, ty := range s.Types {
		if !raiz[ty.Name] {
			continue
		}
		for _, f := range ty.Fields {
			if so != "" && f.Name != so {
				continue
			}
			for _, a := range f.Args {
				if n := a.Type.nome(); n == "String" || n == "ID" {
					alvos = append(alvos, alvo{ty.Name, f.Name, a.Name})
					break
				}
			}
		}
	}
	if len(alvos) == 0 {
		humano("\nnenhum campo com argumento String para testar\n")
		return
	}
	humano("\n-- injeção de aspa em %d campo(s) --\n", len(alvos))
	sem := make(chan struct{}, t)
	var wg sync.WaitGroup
	for _, a := range alvos {
		wg.Add(1)
		go func(a alvo) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			op := "query"
			if a.tipo != s.QueryType.Name {
				op = "mutation"
			}
			q := fmt.Sprintf(`%s{%s(%s:"zzz'\"")  {__typename}}`, op, a.campoNome, a.arg)
			b, _, err := c.executa(ctx, ep, q)
			if err != nil {
				return
			}
			txt := string(b)
			if pistaDeBanco(txt) {
				humano("   [!] %s.%s(%s) -> %s\n", a.tipo, a.campoNome, a.arg, corta(primeiraMensagem(txt), 200))
				emite(map[string]any{"kind": "finding", "ftype": "graphql-injecao", "sev": "crit",
					"title": fmt.Sprintf("erro de banco em %s.%s(%s)", a.tipo, a.campoNome, a.arg),
					"url":   ep, "alvo": a.campoNome,
					"detail": corta(primeiraMensagem(txt), 500),
					"cmds": []string{fmt.Sprintf(`curl -s %s -H 'Content-Type: application/json' -d '{"query":"%s"}'`,
						ep, strings.ReplaceAll(q, `"`, `\"`))}})
			}
		}(a)
	}
	wg.Wait()
}

func pistaDeBanco(s string) bool {
	l := strings.ToLower(s)
	for _, p := range []string{
		"sql syntax", "sqlite", "sequelize", "mysql", "postgres", "psql", "ora-0",
		"syntax error at or near", "unterminated", "mongoerror", "bsonerror",
		"unclosed quotation", "you have an error in your",
	} {
		if strings.Contains(l, p) {
			return true
		}
	}
	return false
}

func primeiraMensagem(s string) string {
	var env struct {
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if json.Unmarshal([]byte(s), &env) == nil && len(env.Errors) > 0 {
		return env.Errors[0].Message
	}
	return s
}

func corta(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ", ") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }
