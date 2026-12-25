package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"
)

const maxBody = 20000

type attempt struct {
	Label       string
	ContentType string
	Fields      map[string]string
}

type result struct {
	Label       string `json:"label"`
	ContentType string `json:"content_type"`
	Status      int    `json:"status"`
	SetCookie   string `json:"set_cookie"`
	Location    string `json:"location"`
	Verdict     string `json:"verdict"`
	Err         string `json:"error,omitempty"`
}

// buildAttempts monta a matriz de FORMATOS de login (form x json, nomes de campo
// diferentes, com/sem tenant) usando a credencial principal, e opcionalmente uma
// matriz de brute a partir das listas fornecidas. Nenhuma credencial fica embutida.
func buildAttempts(user, pass, tenant string, users, passes []string) []attempt {
	att := []attempt{
		{"form username+password", "form", map[string]string{"username": user, "password": pass}},
		{"form email+password", "form", map[string]string{"email": user, "password": pass}},
		{"form user+password", "form", map[string]string{"user": user, "password": pass}},
		{"json username+password", "json", map[string]string{"username": user, "password": pass}},
		{"json email+password", "json", map[string]string{"email": user, "password": pass}},
	}
	if tenant != "" {
		att = append(att,
			attempt{"form username+password+tenant", "form", map[string]string{"username": user, "password": pass, "tenant": tenant}},
			attempt{"json tenant+email+password", "json", map[string]string{"tenant": tenant, "email": user, "password": pass}},
			attempt{"json tenant+username+password", "json", map[string]string{"tenant": tenant, "username": user, "password": pass}},
		)
	}
	for _, u := range users {
		for _, p := range passes {
			att = append(att, attempt{
				Label:       fmt.Sprintf("brute %s / %s", u, p),
				ContentType: "form",
				Fields:      map[string]string{"username": u, "password": p},
			})
		}
	}
	return att
}

func (a attempt) body() (io.Reader, string, error) {
	switch a.ContentType {
	case "json":
		b, err := json.Marshal(a.Fields)
		if err != nil {
			return nil, "", err
		}
		return bytes.NewReader(b), "application/json", nil
	default:
		v := url.Values{}
		for k, val := range a.Fields {
			v.Set(k, val)
		}
		return strings.NewReader(v.Encode()), "application/x-www-form-urlencoded", nil
	}
}

func run(client *http.Client, target, errNeedle, okNeedle string, a attempt) result {
	r := result{Label: a.Label, ContentType: a.ContentType}
	body, ct, err := a.body()
	if err != nil {
		r.Err = err.Error()
		r.Verdict = "-"
		return r
	}
	req, err := http.NewRequest(http.MethodPost, target, body)
	if err != nil {
		r.Err = err.Error()
		r.Verdict = "-"
		return r
	}
	req.Header.Set("Content-Type", ct)
	req.Header.Set("Accept", "*/*")

	resp, err := client.Do(req)
	if err != nil {
		r.Err = err.Error()
		r.Verdict = "-"
		return r
	}
	defer resp.Body.Close()

	r.Status = resp.StatusCode
	r.SetCookie = headerOrDash(resp.Header.Get("Set-Cookie"))
	r.Location = headerOrDash(resp.Header.Get("Location"))

	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	r.Verdict = verdict(resp, data, errNeedle, okNeedle)
	return r
}

// verdict classifica a tentativa. Usa as strings -ok/-err se fornecidas; sem elas,
// cai numa heuristica generica: Set-Cookie novo ou redirect 3xx sugere sucesso.
func verdict(resp *http.Response, body []byte, errNeedle, okNeedle string) string {
	if okNeedle != "" && bytes.Contains(body, []byte(okNeedle)) {
		return "OK"
	}
	if errNeedle != "" && bytes.Contains(body, []byte(errNeedle)) {
		return "ERR"
	}
	if resp.Header.Get("Set-Cookie") != "" || (resp.StatusCode >= 300 && resp.StatusCode < 400) {
		return "OK?"
	}
	return "ERR?"
}

func headerOrDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func main() {
	var (
		target    string
		user      string
		pass      string
		tenant    string
		errNeedle string
		okNeedle  string
		userlist  string
		passlist  string
		asJSON    bool
		timeout   time.Duration
	)
	flag.StringVar(&target, "url", "", "URL do endpoint de login (obrigatorio), ex: http://ALVO/login")
	flag.StringVar(&user, "user", "admin", "identidade principal testada nos formatos (username/email/user)")
	flag.StringVar(&pass, "pass", "admin", "senha principal testada nos formatos")
	flag.StringVar(&tenant, "tenant", "", "tenant/org; vazio pula as variacoes com tenant")
	flag.StringVar(&errNeedle, "err", "", "string no corpo que indica FALHA de login (verdict ERR)")
	flag.StringVar(&okNeedle, "ok", "", "string no corpo que indica SUCESSO de login (verdict OK)")
	flag.StringVar(&userlist, "userlist", "", "arquivo com usuarios (um por linha) para brute opcional")
	flag.StringVar(&passlist, "passlist", "", "arquivo com senhas (uma por linha) para brute opcional")
	flag.BoolVar(&asJSON, "json", false, "saida em NDJSON (um objeto JSON por linha)")
	flag.DurationVar(&timeout, "timeout", 10*time.Second, "timeout por requisicao")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "loginmatrix - descobre o FORMATO de login de um endpoint testando uma matriz de POSTs (uso AUTORIZADO)\n\n")
		fmt.Fprintf(os.Stderr, "Para a mesma credencial, tenta varios formatos (form e JSON; campos username/email/user;\n")
		fmt.Fprintf(os.Stderr, "com/sem tenant) e reporta status, Set-Cookie, Location e um veredito por tentativa.\n")
		fmt.Fprintf(os.Stderr, "O veredito usa -err/-ok se fornecidos; senao, heuristica (Set-Cookie novo ou redirect 3xx = OK?).\n")
		fmt.Fprintf(os.Stderr, "Com -userlist e -passlist, adiciona brute form username+password. Nao segue redirects.\n\n")
		fmt.Fprintf(os.Stderr, "Uso:\n  loginmatrix -url <URL> [-user admin] [-pass admin] [-tenant t] [-err \"...\"] [-json]\n\n")
		fmt.Fprintf(os.Stderr, "Flags:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExemplo:\n  loginmatrix -url http://ALVO/login -user admin -pass admin -json\n")
	}
	flag.Parse()

	if strings.TrimSpace(target) == "" {
		fmt.Fprintln(os.Stderr, "erro: -url e obrigatorio")
		flag.Usage()
		os.Exit(2)
	}
	if _, err := url.ParseRequestURI(target); err != nil {
		fmt.Fprintf(os.Stderr, "erro: -url invalida: %v\n", err)
		os.Exit(2)
	}

	users, err := maybeLines(userlist)
	if err != nil {
		fmt.Fprintf(os.Stderr, "erro lendo -userlist: %v\n", err)
		os.Exit(2)
	}
	passes, err := maybeLines(passlist)
	if err != nil {
		fmt.Fprintf(os.Stderr, "erro lendo -passlist: %v\n", err)
		os.Exit(2)
	}

	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	attempts := buildAttempts(user, pass, tenant, users, passes)

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		for _, a := range attempts {
			_ = enc.Encode(run(client, target, errNeedle, okNeedle, a))
		}
		return
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "LABEL\tCT\tSTATUS\tSET-COOKIE\tLOCATION\tVERDICT")
	for _, a := range attempts {
		r := run(client, target, errNeedle, okNeedle, a)
		status := fmt.Sprintf("%d", r.Status)
		if r.Err != "" {
			status = "ERR:" + r.Err
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
			r.Label, r.ContentType, status,
			truncate(r.SetCookie, 40), truncate(r.Location, 30), r.Verdict)
	}
	w.Flush()
}

// maybeLines le um arquivo de linhas (trim; ignora vazias e #comentarios).
// Caminho vazio retorna lista vazia, sem erro.
func maybeLines(path string) ([]string, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, sc.Err()
}

func truncate(s string, n int) string {
	if s == "" {
		return "-"
	}
	if len(s) > n {
		return s[:n-1] + "\u2026"
	}
	return s
}
