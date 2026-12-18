package main

import (
	"flag"
	"fmt"
	"net/http"
	"os"
)

var (
	urlFlag     = flag.String("url", "", "URL de destino para o SSRF (obrigatório)")
	sessionFlag = flag.String("session", "", "Cookies de sessão para a requisição (opcional)")
	jsonFlag    = flag.Bool("json", false, "Formato de saída NDJSON (opcional)")
	flagUsage   = "Exemplo: ssrf-sqli -url http://example.com -session \"cookie1=value1; cookie2=value2\" -json"
)

func main() {
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Uso: ssrf-sqli %s\n", flagUsage)
		flag.PrintDefaults()
	}
	flag.Parse()

	if *urlFlag == "" {
		flag.Usage()
		os.Exit(1)
	}

	client := &http.Client{}
	req, err := http.NewRequest("GET", *urlFlag, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Erro ao criar a requisição: %v\n", err)
		os.Exit(1)
	}

	if *sessionFlag != "" {
		req.Header.Set("Cookie", *sessionFlag)
	}

	req.Header.Set("User-Agent", "ssrf-sqli")

	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Erro ao enviar a requisição: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	if *jsonFlag {
		fmt.Fprintf(os.Stdout, "{\"url\": \"%s\", \"status_code\": %d}\n", *urlFlag, resp.StatusCode)
	} else {
		fmt.Printf("Status Code: %d\n", resp.StatusCode)
	}
}
