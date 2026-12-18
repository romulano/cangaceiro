package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

func usage() {
	fmt.Fprintf(os.Stderr, `authrawdump - POST JSON e despeja status, todos os headers (incl. múltiplos Set-Cookie) e body bruto.

Uso:
  authrawdump [flags] <url> <json-body>

Flags (devem vir antes dos argumentos posicionais):
`)
	flag.PrintDefaults()
	fmt.Fprintf(os.Stderr, `
Proxy: respeita HTTP_PROXY/HTTPS_PROXY/NO_PROXY do ambiente; sem elas, conexão direta.

Exemplo:
  HTTPS_PROXY=http://127.0.0.1:8080 authrawdump -timeout 15s https://alvo.exemplo/api/login '{"user":"a","pass":"b"}'
  authrawdump -json https://alvo.exemplo/api/login '{"user":"a"}'
`)
}

func main() {
	jsonOut := flag.Bool("json", false, "saída NDJSON (um objeto por linha)")
	timeout := flag.Duration("timeout", 30*time.Second, "timeout total da requisição")
	insecure := flag.Bool("insecure", true, "não verifica certificado TLS (aceita o cert do proxy); use -insecure=false para verificar")
	flag.Usage = usage
	flag.Parse()

	if flag.NArg() != 2 {
		fmt.Fprintln(os.Stderr, "erro: informe <url> e <json-body>")
		usage()
		os.Exit(2)
	}
	url, body := flag.Arg(0), flag.Arg(1)
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		fmt.Fprintln(os.Stderr, "erro: a URL deve começar com http:// ou https://")
		os.Exit(2)
	}

	client := &http.Client{
		Timeout: *timeout,
		Transport: &http.Transport{
			Proxy:           http.ProxyFromEnvironment,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: *insecure},
		},
	}

	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		fmt.Fprintln(os.Stderr, "erro: requisição inválida:", err)
		os.Exit(2)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		if *jsonOut {
			emit(map[string]any{"type": "error", "error": err.Error()})
		} else {
			fmt.Fprintln(os.Stderr, "erro:", err)
		}
		os.Exit(1)
	}
	defer resp.Body.Close()

	raw, rerr := io.ReadAll(resp.Body)

	type kv struct{ k, v string }
	var hs []kv
	for _, v := range resp.Header["Set-Cookie"] {
		hs = append(hs, kv{"Set-Cookie", v})
	}
	names := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		if k != "Set-Cookie" {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	for _, k := range names {
		for _, v := range resp.Header[k] {
			hs = append(hs, kv{k, v})
		}
	}

	if *jsonOut {
		emit(map[string]any{"type": "response", "status": resp.StatusCode, "status_text": resp.Status, "proto": resp.Proto})
		for _, h := range hs {
			emit(map[string]any{"type": "header", "name": h.k, "value": h.v})
		}
		emit(map[string]any{"type": "body", "length": len(raw), "body": string(raw)})
	} else {
		fmt.Printf("Status: %d (%s)\n", resp.StatusCode, resp.Status)
		for _, h := range hs {
			fmt.Printf("%s: %s\n", h.k, h.v)
		}
		fmt.Println()
		os.Stdout.Write(raw)
		if len(raw) > 0 && raw[len(raw)-1] != '\n' {
			fmt.Println()
		}
	}

	if rerr != nil {
		fmt.Fprintln(os.Stderr, "erro lendo body:", rerr)
		os.Exit(1)
	}
}

func emit(v any) {
	b, _ := json.Marshal(v)
	fmt.Println(string(b))
}
