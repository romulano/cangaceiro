package main

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const maxBody = 32 << 20

func usage() {
	fmt.Fprint(os.Stderr, `rawauthclient - POST JSON e imprime status, TODOS os headers (inclusive varios Set-Cookie) e body.

Uso:
  rawauthclient -url <URL> -body '<json>' [flags]

Flags:
`)
	flag.PrintDefaults()
	fmt.Fprint(os.Stderr, `
O proxy e lido do ambiente (HTTPS_PROXY, HTTP_PROXY, NO_PROXY) via http.ProxyFromEnvironment.

Exemplos:
  rawauthclient -url https://alvo.exemplo/api/login -body '{"user":"a","pass":"b"}'
  HTTPS_PROXY=http://127.0.0.1:8080 rawauthclient -url https://alvo.exemplo/login -body '{}' -out resp.txt -json

Codigos de saida: 0 ok, 1 erro de requisicao/IO, 2 erro de uso.
`)
}

func main() {
	flag.Usage = usage
	var (
		rawURL   = flag.String("url", "", "URL de destino (http/https) [obrigatorio]")
		body     = flag.String("body", "", "corpo JSON do POST [obrigatorio]")
		out      = flag.String("out", "", "grava a saida completa (status+headers+body) neste arquivo")
		quiet    = flag.Bool("quiet", false, "com -out, nao imprime no stdout")
		asJSON   = flag.Bool("json", false, "saida NDJSON (um objeto por linha)")
		timeout  = flag.Duration("timeout", 30*time.Second, "timeout total da requisicao")
		insecure = flag.Bool("insecure", true, "ignora validacao de certificado TLS (InsecureSkipVerify)")
		follow   = flag.Bool("follow", false, "segue redirecionamentos (padrao: nao segue)")
	)
	flag.Parse()

	if *rawURL == "" || *body == "" || flag.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "erro: -url e -body sao obrigatorios")
		flag.Usage()
		os.Exit(2)
	}
	u, err := url.Parse(*rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		fmt.Fprintln(os.Stderr, "erro: -url invalida (use http:// ou https://)")
		os.Exit(2)
	}
	if !json.Valid([]byte(*body)) {
		fmt.Fprintln(os.Stderr, "erro: -body nao e JSON valido")
		os.Exit(2)
	}
	if *quiet && *out == "" {
		fmt.Fprintln(os.Stderr, "erro: -quiet exige -out")
		os.Exit(2)
	}

	tr := &http.Transport{
		Proxy:           http.ProxyFromEnvironment,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: *insecure},
	}
	client := &http.Client{Transport: tr, Timeout: *timeout}
	if !*follow {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}

	req, err := http.NewRequest(http.MethodPost, *rawURL, strings.NewReader(*body))
	if err != nil {
		fmt.Fprintln(os.Stderr, "erro:", err)
		os.Exit(2)
	}
	req.Header.Set("Content-Type", "application/json")

	var buf bytes.Buffer
	resp, err := client.Do(req)
	if err != nil {
		if *asJSON {
			json.NewEncoder(os.Stdout).Encode(map[string]any{"event": "error", "error": err.Error()})
		}
		fmt.Fprintln(os.Stderr, "erro na requisicao:", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		fmt.Fprintln(os.Stderr, "erro lendo body:", err)
		os.Exit(1)
	}

	keys := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	if *asJSON {
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.Encode(map[string]any{"event": "status", "url": *rawURL, "proto": resp.Proto, "status": resp.StatusCode, "status_text": resp.Status})
		for _, k := range keys {
			for _, v := range resp.Header[k] {
				enc.Encode(map[string]any{"event": "header", "name": k, "value": v})
			}
		}
		for _, c := range resp.Header["Set-Cookie"] {
			enc.Encode(map[string]any{"event": "set_cookie", "value": c})
		}
		b := map[string]any{"event": "body", "length": len(data)}
		if utf8.Valid(data) {
			b["body"] = string(data)
		} else {
			b["body_b64"] = base64.StdEncoding.EncodeToString(data)
		}
		enc.Encode(b)
	} else {
		fmt.Fprintf(&buf, "%s %s\n", resp.Proto, resp.Status)
		for _, k := range keys {
			for _, v := range resp.Header[k] {
				fmt.Fprintf(&buf, "%s: %s\n", k, v)
			}
		}
		buf.WriteString("\n")
		buf.Write(data)
		if len(data) > 0 && data[len(data)-1] != '\n' {
			buf.WriteString("\n")
		}
	}

	if *out != "" {
		if err := os.WriteFile(*out, buf.Bytes(), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, "erro gravando -out:", err)
			os.Exit(1)
		}
	}
	if !*quiet {
		os.Stdout.Write(buf.Bytes())
	}
}
