// kubehammer: martela uma URL HTTP até um apiserver instável responder de verdade.
// Somente biblioteca padrão. Nada destrutivo: apenas requisições repetidas.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	maxReadBody    = 1 << 20 // limite de leitura do corpo para análise (1 MiB)
	printBodyN     = 6000    // bytes do corpo exibidos em caso de sucesso
	snippetN       = 160     // runas do trecho mostrado por tentativa
	attemptTimeout = 20 * time.Second
)

func main() {
	flag.Usage = usage
	var (
		urlStr  = flag.String("url", "", "URL do apiserver a martelar (obrigatório)")
		tokFile = flag.String("tokfile", "", "arquivo com o bearer token (enviado como Authorization: Bearer <tok>)")
		method  = flag.String("method", "GET", "método HTTP usado em cada tentativa")
		body    = flag.String("body", "", "corpo da requisição enviado em cada tentativa")
		dur     = flag.Duration("dur", 90*time.Second, "tempo total martelando (ex.: 90s, 3m)")
		gap     = flag.Duration("gap", 1*time.Second, "intervalo entre tentativas (ex.: 1s, 500ms)")
		outFile = flag.String("out", "", "arquivo onde gravar o corpo da resposta boa")
		asJSON  = flag.Bool("json", false, "emite NDJSON (um objeto JSON por linha) em vez de texto humano")
	)
	flag.Parse()

	if *urlStr == "" {
		fmt.Fprintln(os.Stderr, "erro: -url é obrigatório")
		flag.Usage()
		os.Exit(2)
	}
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "erro: argumentos posicionais não são suportados: %v\n", flag.Args())
		os.Exit(2)
	}
	m := strings.ToUpper(strings.TrimSpace(*method))
	if m == "" {
		fmt.Fprintln(os.Stderr, "erro: -method não pode ser vazio")
		os.Exit(2)
	}
	if *dur <= 0 {
		fmt.Fprintln(os.Stderr, "erro: -dur deve ser > 0")
		os.Exit(2)
	}
	if *gap < 0 {
		fmt.Fprintln(os.Stderr, "erro: -gap deve ser >= 0")
		os.Exit(2)
	}

	token := ""
	if *tokFile != "" {
		b, err := os.ReadFile(*tokFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro: lendo -tokfile: %v\n", err)
			os.Exit(2)
		}
		token = strings.TrimSpace(string(b))
		if token == "" {
			fmt.Fprintf(os.Stderr, "erro: -tokfile %q está vazio\n", *tokFile)
			os.Exit(2)
		}
	}

	client := &http.Client{
		Transport: &http.Transport{
			Proxy:             http.ProxyFromEnvironment,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			ForceAttemptHTTP2: true,
		},
	}

	rep := newReporter(*asJSON)
	rep.emit(startEv{
		Event:          "start",
		Method:         m,
		URL:            *urlStr,
		Dur:            dur.String(),
		Gap:            gap.String(),
		Token:          token != "",
		TLSVerification: "skip",
	})
	rep.humanf("kubehammer: %s %s dur=%s gap=%s\n", m, *urlStr, dur.String(), gap.String())

	deadline := time.Now().Add(*dur)
	attempts := 0

	for time.Now().Before(deadline) {
		attempts++
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		timeout := attemptTimeout
		if remaining < timeout {
			timeout = remaining
		}

		r := doAttempt(client, attempts, m, *urlStr, token, *body, timeout)
		if r.fatal != nil {
			fmt.Fprintf(os.Stderr, "erro: montando requisição: %v\n", r.fatal)
			os.Exit(2)
		}

		if r.err != nil {
			rep.humanf("i=%d ERR %s\n", r.i, oneLine(r.err.Error()))
			rep.emit(attemptEv{Event: "attempt", I: r.i, Ms: r.ms, Error: r.err.Error()})
			pause(deadline, *gap)
			continue
		}

		snip := snippet(r.body)
		rep.humanf("i=%d %d %s\n", r.i, r.status, snip)
		rep.emit(attemptEv{
			Event:   "attempt",
			I:       r.i,
			Status:  r.status,
			Ms:      r.ms,
			Good:    r.good,
			Snippet: snip,
		})

		if !r.good {
			pause(deadline, *gap)
			continue
		}

		// Resposta boa: relata, grava (se pedido) e sai com 0.
		outPath := ""
		if *outFile != "" {
			if err := os.WriteFile(*outFile, r.body, 0o600); err != nil {
				fmt.Fprintf(os.Stderr, "aviso: gravando -out: %v\n", err)
			} else {
				outPath = *outFile
			}
		}

		rep.humanf("OK %d\n", r.status)
		if !rep.json {
			printBody := r.body
			if len(printBody) > printBodyN {
				printBody = printBody[:printBodyN]
			}
			if len(printBody) > 0 {
				_, _ = os.Stdout.Write(printBody)
			}
			if len(printBody) == 0 || printBody[len(printBody)-1] != '\n' {
				fmt.Fprintln(os.Stdout)
			}
		}
		rep.emit(okEv{
			Event:  "ok",
			I:      r.i,
			Status: r.status,
			Ms:     r.ms,
			Body:   cutBody(r.body, printBodyN),
			Out:    outPath,
		})
		if outPath != "" {
			rep.humanf("(corpo gravado em %s)\n", outPath)
		}
		os.Exit(0)
	}

	rep.humanf("FAIL dur\n")
	rep.emit(failEv{Event: "fail", Dur: dur.String(), Attempts: attempts, Reason: "dur exhausted"})
	os.Exit(1)
}

func usage() {
	w := flag.CommandLine.Output()
	fmt.Fprint(w, `kubehammer — martelo HTTP para apiserver intermitente (VPN instável)

Repete a requisição até que o caminho instável abra uma janela e uma resposta
HTTP "boa" chegue. Conexão TLS sem verificação de certificado e proxy lido do
ambiente (HTTP_PROXY / HTTPS_PROXY / NO_PROXY).

Resposta "ruim" (continua martelando) é somente: 502 cujo corpo contém
"no route to host" — o proxy/rede dizendo que o upstream caiu.
Qualquer outra resposta HTTP encerra o martelo com sucesso.

Uso:
  kubehammer -url URL [flags]

Flags:
`)
	flag.PrintDefaults()
	fmt.Fprint(w, `
Saída humana:
  i=<n> <status> <trecho>   uma linha por tentativa
  OK <status>               sucesso; em seguida o corpo (até 6000 bytes)
  FAIL dur                  -dur esgotado sem resposta boa

Códigos de saída: 0 = resposta boa; 1 = -dur esgotado; 2 = erro de uso.

Exemplos:
  kubehammer -url https://10.0.0.10:6443/healthz -tokfile token.txt -dur 120s -gap 500ms
  kubehammer -url https://10.0.0.10:6443/version -dur 60s -json
  kubehammer -url https://10.0.0.10:6443/api/v1/namespaces -method POST -body '{}' -out resp.json
`)
}

type attemptResult struct {
	i     int
	status int
	ms    int64
	good  bool
	body  []byte
	err   error
	fatal error
}

func doAttempt(client *http.Client, i int, method, url, token, reqBody string, timeout time.Duration) attemptResult {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var rd io.Reader
	if reqBody != "" {
		rd = strings.NewReader(reqBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return attemptResult{i: i, fatal: err}
	}
	req.Header.Set("User-Agent", "kubehammer/1.0")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	start := time.Now()
	resp, err := client.Do(req)
	ms := time.Since(start).Milliseconds()
	if err != nil {
		return attemptResult{i: i, ms: ms, err: err}
	}
	defer resp.Body.Close()

	data, rerr := io.ReadAll(io.LimitReader(resp.Body, maxReadBody))
	if rerr != nil {
		return attemptResult{
			i:      i,
			ms:     ms,
			status: resp.StatusCode,
			err:    fmt.Errorf("lendo corpo de %d: %w", resp.StatusCode, rerr),
		}
	}

	// Ruim = 502 + "no route to host". Todo o resto conta como janela aberta.
	bad := resp.StatusCode == http.StatusBadGateway && containsFold(string(data), "no route to host")
	return attemptResult{i: i, ms: ms, status: resp.StatusCode, good: !bad, body: data}
}

func containsFold(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}

// pause dorme gap, mas nunca além do deadline.
func pause(deadline time.Time, gap time.Duration) {
	if gap <= 0 {
		return
	}
	wait := time.Until(deadline)
	if wait <= 0 {
		return
	}
	if gap < wait {
		wait = gap
	}
	time.Sleep(wait)
}

func snippet(b []byte) string {
	return oneLine(string(b))
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > snippetN {
		return string(r[:snippetN]) + "..."
	}
	return s
}

func cutBody(b []byte, n int) string {
	if len(b) > n {
		b = b[:n]
	}
	return string(b)
}

// ---- saída (humana ou NDJSON) ----

type reporter struct {
	json bool
	enc  *json.Encoder
}

func newReporter(asJSON bool) *reporter {
	if !asJSON {
		return &reporter{}
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	return &reporter{json: true, enc: enc}
}

func (r *reporter) emit(v any) {
	if r.json {
		_ = r.enc.Encode(v)
	}
}

func (r *reporter) humanf(format string, a ...any) {
	if !r.json {
		fmt.Fprintf(os.Stdout, format, a...)
	}
}

type startEv struct {
	Event           string `json:"event"`
	Method          string `json:"method"`
	URL             string `json:"url"`
	Dur             string `json:"dur"`
	Gap             string `json:"gap"`
	Token           bool   `json:"token"`
	TLSVerification string `json:"tls_verify"`
}

type attemptEv struct {
	Event   string `json:"event"`
	I       int    `json:"i"`
	Status  int    `json:"status,omitempty"`
	Ms      int64  `json:"ms"`
	Good    bool   `json:"good"`
	Error   string `json:"error,omitempty"`
	Snippet string `json:"snippet,omitempty"`
}

type okEv struct {
	Event  string `json:"event"`
	I      int    `json:"i"`
	Status int    `json:"status"`
	Ms     int64  `json:"ms"`
	Body   string `json:"body"`
	Out    string `json:"out,omitempty"`
}

type failEv struct {
	Event    string `json:"event"`
	Dur      string `json:"dur"`
	Attempts int    `json:"attempts"`
	Reason   string `json:"reason"`
}
