package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	url      = flag.String("u", "", "endpoint GraphQL (ex.: https://alvo/api/gql)")
	typeName = flag.String("type", "Query", "tipo raiz a enumerar: Query ou Mutation")
	seedFile = flag.String("w", "", "arquivo com nomes candidatos (um por linha); vazio = lista embutida")
	rate     = flag.Int("rate", 10, "teto de requisições por segundo (modo bounty: <= 20)")
	conc     = flag.Int("c", 4, "requisições simultâneas")
	rounds   = flag.Int("rounds", 3, "rodadas de expansão: realimenta as sugestões achadas")
	timeout  = flag.Duration("timeout", 20*time.Second, "timeout por requisição")
	asJSON   = flag.Bool("json", false, "NDJSON no stdout")
	headers  headerList
	verbose  = flag.Bool("v", false, "mostra cada resposta")
)

type headerList []string

func (h *headerList) String() string     { return strings.Join(*h, ",") }
func (h *headerList) Set(s string) error { *h = append(*h, s); return nil }

var reSuggest = regexp.MustCompile(`Did you mean ([^?]+)\?`)
var reQuoted = regexp.MustCompile(`"([A-Za-z_][A-Za-z0-9_]*)"`)

var builtin = []string{
	"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m",
	"n", "o", "p", "q", "r", "s", "t", "u", "v", "w", "x", "y", "z",
	"account", "accounts", "user", "users", "me", "viewer", "node", "nodes",
	"admin", "admins", "org", "organization", "organizations", "team", "teams",
	"member", "members", "invite", "invites", "invitation", "token", "tokens",
	"apiKey", "api_key", "api_keys", "key", "keys", "secret", "secrets",
	"session", "sessions", "role", "roles", "permission", "permissions",
	"billing", "subscription", "plan", "usage", "usages", "invoice", "invoices",
	"file", "files", "upload", "uploads", "dataset", "datasets", "data",
	"event", "events", "log", "logs", "audit", "audits", "notification", "notifications",
	"search", "query", "list", "get", "find", "byId", "by_id", "all",
	"feature", "features", "flag", "flags", "config", "configuration", "settings",
	"customer", "customers", "contact", "contacts", "lead", "leads",
	"report", "reports", "export", "exports", "job", "jobs", "task", "tasks",
	"connection", "connections", "integration", "integrations", "webhook", "webhooks",
	"create", "update", "delete", "remove", "add", "set", "switch", "impersonate",
	"login", "logout", "signup", "register", "reset", "verify", "confirm",
	"roster", "rosters", "cohort", "cohorts", "trait", "traits", "scope", "scopes",
	"outcome", "outcomes", "persona", "personas", "pipeline", "pipelines",
	"stream", "streams", "target", "targets", "place", "places", "recommender",
	"analysis", "analyses", "explore", "inform", "knowledge", "support", "ticket",
}

type result struct {
	Kind    string   `json:"kind"`
	Type    string   `json:"type"`
	Field   string   `json:"field"`
	Source  string   `json:"source,omitempty"`
	Fields  []string `json:"fields,omitempty"`
	Message string   `json:"message,omitempty"`
}

func main() {
	flag.Var(&headers, "H", "header extra, repetível (ex.: -H 'authorization: Bearer ...')")
	flag.Usage = usage
	flag.Parse()
	if *url == "" {
		usage()
		os.Exit(2)
	}
	if *rate > 20 {
		fmt.Fprintln(os.Stderr, "aviso: -rate acima de 20 req/s viola o freio do modo bounty; limitando a 20")
		*rate = 20
	}
	if *rate < 1 {
		*rate = 1
	}

	seeds := builtin
	if *seedFile != "" {
		b, err := os.ReadFile(*seedFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "erro lendo wordlist:", err)
			os.Exit(1)
		}
		seeds = nil
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				seeds = append(seeds, l)
			}
		}
	}

	known := map[string]bool{}
	tried := map[string]bool{}
	var mu sync.Mutex

	tick := time.NewTicker(time.Second / time.Duration(*rate))
	defer tick.Stop()

	client := &http.Client{Timeout: *timeout}

	probe := func(cand string) {
		<-tick.C
		msg, exists := ask(client, cand)
		mu.Lock()
		defer mu.Unlock()
		if exists {
			known[cand] = true
			emit(result{Kind: "field", Type: *typeName, Field: cand, Source: "exists"})
			return
		}
		if *verbose && msg != "" {
			fmt.Fprintln(os.Stderr, "  ", cand, "->", msg)
		}
		for _, s := range parseSuggestions(msg) {
			if !known[s] {
				known[s] = true
				emit(result{Kind: "field", Type: *typeName, Field: s, Source: "suggestion:" + cand})
			}
		}
	}

	queue := seeds
	for round := 0; round < *rounds; round++ {
		if len(queue) == 0 {
			break
		}
		if !*asJSON {
			fmt.Fprintf(os.Stderr, "[rodada %d] %d candidatos, %d campos conhecidos\n", round+1, len(queue), len(known))
		}
		var wg sync.WaitGroup
		sem := make(chan struct{}, *conc)
		for _, c := range queue {
			mu.Lock()
			skip := tried[c]
			tried[c] = true
			mu.Unlock()
			if skip {
				continue
			}
			wg.Add(1)
			sem <- struct{}{}
			go func(c string) {
				defer wg.Done()
				defer func() { <-sem }()
				probe(c)
			}(c)
		}
		wg.Wait()
		queue = nil
		mu.Lock()
		for k := range known {
			for _, v := range neighbors(k) {
				if !tried[v] {
					queue = append(queue, v)
				}
			}
		}
		mu.Unlock()
		sort.Strings(queue)
	}

	mu.Lock()
	out := make([]string, 0, len(known))
	for k := range known {
		out = append(out, k)
	}
	mu.Unlock()
	sort.Strings(out)
	if *asJSON {
		emit(result{Kind: "summary", Type: *typeName, Fields: out})
	} else {
		fmt.Printf("\n== %s: %d campos descobertos\n", *typeName, len(out))
		for _, f := range out {
			fmt.Println(" ", f)
		}
	}
}

func neighbors(s string) []string {
	var out []string
	if len(s) > 2 {
		out = append(out, s[:len(s)-1], s+"s", s+"x")
	}
	for _, suf := range []string{"_by_id", "ById", "_id", "s"} {
		out = append(out, s+suf)
	}
	return out
}

func ask(c *http.Client, field string) (string, bool) {
	q := fmt.Sprintf("query{ %s }", field)
	if *typeName == "Mutation" {
		q = fmt.Sprintf("mutation{ %s }", field)
	}
	body, _ := json.Marshal(map[string]any{"query": q})
	req, err := http.NewRequest("POST", *url, bytes.NewReader(body))
	if err != nil {
		return "", false
	}
	req.Header.Set("content-type", "application/json")
	for _, h := range headers {
		if i := strings.Index(h, ":"); i > 0 {
			req.Header.Set(strings.TrimSpace(h[:i]), strings.TrimSpace(h[i+1:]))
		}
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	s := string(raw)
	if strings.Contains(s, `Cannot query field "`+field+`"`) {
		return s, false
	}
	if strings.Contains(s, "must have a selection of subfields") ||
		strings.Contains(s, "argument") && strings.Contains(s, "required") ||
		strings.Contains(s, `"data"`) {
		return s, true
	}
	return s, false
}

func parseSuggestions(msg string) []string {
	m := reSuggest.FindStringSubmatch(msg)
	if m == nil {
		return nil
	}
	var out []string
	for _, q := range reQuoted.FindAllStringSubmatch(m[1], -1) {
		out = append(out, q[1])
	}
	return out
}

func emit(r result) {
	if *asJSON {
		b, _ := json.Marshal(r)
		fmt.Println(string(b))
		return
	}
	switch r.Kind {
	case "field":
		fmt.Printf("[+] %s.%s   (%s)\n", r.Type, r.Field, r.Source)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `gqlsuggest 1.0 — enumera schema GraphQL com introspecção DESLIGADA

O servidor recusa __schema, mas continua respondendo a campo inexistente com
"Cannot query field X on type Y. Did you mean A ou B?". Essa sugestão é um
oráculo: sopra-se um vocabulário de nomes e colhe-se o schema que vaza nas
mensagens de erro. As sugestões achadas realimentam as rodadas seguintes.

USO
  gqlsuggest -u <endpoint> [-type Query|Mutation] [-H "k: v"] [-rate 10]

OPÇÕES
  -u <url>        endpoint GraphQL (obrigatório)
  -type <T>       tipo raiz: Query (padrão) ou Mutation
  -w <arquivo>    wordlist de candidatos (padrão: vocabulário embutido)
  -H "K: V"       header extra, repetível (autenticação)
  -rate <n>       teto de requisições por segundo (padrão 10; máximo 20)
  -c <n>          simultâneas (padrão 4)
  -rounds <n>     rodadas de expansão a partir do que já foi achado (padrão 3)
  -timeout <dur>  por requisição (padrão 20s)
  -v              imprime cada resposta em stderr
  -json           NDJSON no stdout
  -h              esta ajuda

EXEMPLOS
  gqlsuggest -u https://alvo/api/gql -H "authorization: Bearer $T"
  gqlsuggest -u https://alvo/api/gql -type Mutation -rate 8 -json

FREIO
  Nasce com teto de taxa porque é feito para rodar contra produção de terceiro.
  -rate acima de 20 é rebaixado automaticamente.
`)
}
