package main

import (
	"bytes"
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

const appName = "kubeclient-nx"

func main() {
	os.Exit(run())
}

func run() int {
	urlFlag := flag.String("url", "", "URL completa do alvo (obrigatorio), ex: https://10.0.0.1:6443/version")
	tokfile := flag.String("tokfile", "", "arquivo com o bearer token (lido e TrimSpace); vazio = sem header Authorization")
	methodFlag := flag.String("method", "GET", "metodo HTTP (GET, POST, PUT, PATCH, DELETE, HEAD)")
	bodyFlag := flag.String("body", "", "corpo da requisicao; se comecar com @, le o arquivo indicado")
	timeout := flag.Duration("timeout", 20*time.Second, "timeout total da requisicao (ex: 5s, 1m)")
	save := flag.String("save", "", "grava o corpo da resposta neste arquivo")
	maxOut := flag.Int("max", 4000, "trunca o corpo impresso em stdout em bytes (0 = sem limite)")
	jsonOut := flag.Bool("json", false, "saida NDJSON: um objeto JSON por linha")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "%s: cliente HTTP direto, sem proxy, Bearer token e TLS skip-verify.\n", appName)
		fmt.Fprintf(os.Stderr, "Pensado para apiserver k3s com certificado self-signed. Nunca usa HTTP_PROXY/HTTPS_PROXY.\n\n")
		fmt.Fprintf(os.Stderr, "Uso:\n  %s -url https://HOST:6443/version [flags]\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Flags:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExemplos:\n")
		fmt.Fprintf(os.Stderr, "  %s -url https://10.0.0.1:6443/version\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -url https://10.0.0.1:6443/api/v1/nodes -tokfile token.txt -max 0 -json\n", os.Args[0])
	}
	flag.Parse()

	if strings.TrimSpace(*urlFlag) == "" {
		fmt.Fprintln(os.Stderr, "erro: -url e obrigatorio")
		flag.Usage()
		return 2
	}

	method := strings.ToUpper(strings.TrimSpace(*methodFlag))
	if method == "" {
		method = http.MethodGet
	}

	var token string
	if *tokfile != "" {
		raw, err := os.ReadFile(*tokfile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "erro: nao foi possivel ler -tokfile: %v\n", err)
			if *jsonOut {
				emitJSON(map[string]any{"event": "error", "stage": "token", "error": err.Error()})
			}
			return 2
		}
		token = strings.TrimSpace(string(raw))
	}

	var bodyBytes []byte
	if *bodyFlag != "" {
		if strings.HasPrefix(*bodyFlag, "@") {
			p := strings.TrimSpace(strings.TrimPrefix(*bodyFlag, "@"))
			if p == "" {
				fmt.Fprintln(os.Stderr, "erro: -body @ exige um caminho de arquivo")
				return 2
			}
			b, err := os.ReadFile(p)
			if err != nil {
				fmt.Fprintf(os.Stderr, "erro: nao foi possivel ler o corpo de %s: %v\n", p, err)
				if *jsonOut {
					emitJSON(map[string]any{"event": "error", "stage": "body", "error": err.Error()})
				}
				return 2
			}
			bodyBytes = b
		} else {
			bodyBytes = []byte(*bodyFlag)
		}
	}

	var reqBody io.Reader
	if bodyBytes != nil {
		reqBody = bytes.NewReader(bodyBytes)
	}

	req, err := http.NewRequest(method, *urlFlag, reqBody)
	if err != nil {
		fmt.Fprintf(os.Stderr, "erro: URL ou metodo invalido: %v\n", err)
		if *jsonOut {
			emitJSON(map[string]any{"event": "error", "stage": "request", "error": err.Error()})
		}
		return 2
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Accept", "application/json, */*")
	if bodyBytes != nil && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}

	// Proxy nil: ignora HTTP_PROXY/HTTPS_PROXY/NO_PROXY do ambiente de proposito.
	tr := &http.Transport{
		Proxy: nil,
		// Certificado self-signed do k3s: nao valida a cadeia.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{Transport: tr, Timeout: *timeout}

	if *jsonOut {
		emitJSON(map[string]any{
			"event":    "request",
			"method":   method,
			"url":      *urlFlag,
			"auth":     token != "",
			"body_len": len(bodyBytes),
		})
	}

	start := time.Now()
	resp, err := client.Do(req)
	elapsed := time.Since(start)
	if err != nil {
		fmt.Fprintf(os.Stderr, "erro de rede: %v\n", err)
		if *jsonOut {
			emitJSON(map[string]any{
				"event":         "error",
				"stage":         "do",
				"network_error": true,
				"error":         err.Error(),
				"method":        method,
				"url":           *urlFlag,
				"elapsed_ms":    elapsed.Milliseconds(),
			})
		}
		return 1
	}
	defer resp.Body.Close()

	data, readErr := io.ReadAll(resp.Body)
	if readErr != nil {
		fmt.Fprintf(os.Stderr, "erro ao ler o corpo da resposta: %v\n", readErr)
		if *jsonOut {
			emitJSON(map[string]any{
				"event":      "error",
				"stage":      "read_body",
				"error":      readErr.Error(),
				"status":     resp.StatusCode,
				"url":        *urlFlag,
				"elapsed_ms": time.Since(start).Milliseconds(),
			})
		}
		return 1
	}

	saved := false
	if *save != "" {
		if err := os.WriteFile(*save, data, 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "erro: nao foi possivel gravar -save %s: %v\n", *save, err)
			if *jsonOut {
				emitJSON(map[string]any{
					"event": "error",
					"stage": "save",
					"error": err.Error(),
					"path":  *save,
				})
			}
			return 1
		}
		saved = true
	}

	preview := data
	truncated := false
	if *maxOut > 0 && len(preview) > *maxOut {
		preview = preview[:*maxOut]
		truncated = true
	}

	contentType := resp.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "(nenhum)"
	}

	if *jsonOut {
		emitJSON(map[string]any{
			"event":        "response",
			"status":       resp.StatusCode,
			"status_text":  http.StatusText(resp.StatusCode),
			"content_type": contentType,
			"duration_ms":  elapsed.Milliseconds(),
			"size":         len(data),
			"saved":        saved,
			"save_path":    *save,
			"truncated":    truncated,
			"method":       method,
			"url":          *urlFlag,
			"body":         strings.ToValidUTF8(string(preview), "?"),
		})
		return 0
	}

	fmt.Printf("STATUS %d", resp.StatusCode)
	if t := http.StatusText(resp.StatusCode); t != "" {
		fmt.Printf(" %s", t)
	}
	fmt.Println()
	fmt.Printf("Content-Type: %s\n", contentType)
	fmt.Printf("Tamanho: %d bytes em %d ms\n", len(data), elapsed.Milliseconds())
	if saved {
		fmt.Printf("Gravado em: %s\n", *save)
	}
	fmt.Println()
	os.Stdout.Write(preview)
	if truncated {
		fmt.Printf("\n... truncado: %d de %d bytes (use -max 0 para ver tudo)\n", len(preview), len(data))
	}
	if len(preview) > 0 && preview[len(preview)-1] != '\n' {
		fmt.Println()
	}
	return 0
}

func emitJSON(v map[string]any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}
