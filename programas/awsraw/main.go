// awsraw envia uma requisicao HTTPS ja assinada (ex.: SigV4) exatamente como
// descrita em um JSON, saindo por proxy (HTTPS_PROXY/HTTP_PROXY/NO_PROXY) e com
// verificacao de certificado desligada (saida por proxy MITM autorizado).
// Nada e re-assinado: nenhum header e adicionado ou removido alem do Host da URL.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	toolName     = "awsraw"
	defaultSpec  = "/tmp/awsraw.json"
	maxBodyRead  = 1 << 20 // bytes lidos do corpo da resposta
	maxBodyChars = 4000    // limite de caracteres do corpo exibido
)

// enc escreve NDJSON (um objeto JSON por linha) sem escapar HTML.
var enc *json.Encoder

// spec e o formato do arquivo JSON lido por -spec.
type spec struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

type startEvent struct {
	Tool   string `json:"tool"`
	Event  string `json:"event"`
	Spec   string `json:"spec"`
	Method string `json:"method"`
	URL    string `json:"url"`
}

type requestEvent struct {
	Tool    string            `json:"tool"`
	Event   string            `json:"event"`
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Host    string            `json:"host"`
	Headers map[string]string `json:"headers"`
	BodyLen int               `json:"body_len"`
}

type resultEvent struct {
	Tool      string `json:"tool"`
	Status    int    `json:"status"`
	RequestID string `json:"request_id"`
	Body      string `json:"body"`
	BodyLen   int    `json:"body_len"`
	ElapsedMS int64  `json:"elapsed_ms"`
}

type errorEvent struct {
	Tool  string `json:"tool"`
	Error string `json:"error"`
}

func main() {
	var (
		specPath string
		dump     bool
		timeout  time.Duration
		jsonMode bool
	)

	flag.StringVar(&specPath, "spec", defaultSpec, "caminho do JSON de especificacao da requisicao (default /tmp/awsraw.json)")
	flag.BoolVar(&dump, "dump", false, "imprime tambem os headers enviados (evento NDJSON \"request\")")
	flag.DurationVar(&timeout, "timeout", 30*time.Second, "timeout total da requisicao (ex.: 10s, 1m)")
	flag.BoolVar(&jsonMode, "json", false, "modo NDJSON: emite um evento \"start\" antes do resultado (a saida ja e sempre JSON por linha)")
	flag.Usage = usage
	flag.Parse()

	// Permite tambem passar o caminho da spec como argumento posicional.
	specFlagSet := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "spec" {
			specFlagSet = true
		}
	})
	if flag.NArg() > 1 {
		fmt.Fprintf(os.Stderr, "%s: argumentos demais: %v\n\n", toolName, flag.Args())
		flag.Usage()
		os.Exit(2)
	}
	if flag.NArg() == 1 && !specFlagSet {
		specPath = flag.Arg(0)
	}
	if timeout <= 0 {
		fmt.Fprintf(os.Stderr, "%s: -timeout precisa ser maior que zero\n\n", toolName)
		flag.Usage()
		os.Exit(2)
	}

	enc = json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)

	sp, err := loadSpec(specPath)
	if err != nil {
		fail(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	req, err := buildRequest(ctx, sp)
	if err != nil {
		fail(err)
	}

	if jsonMode {
		emit(startEvent{Tool: toolName, Event: "start", Spec: specPath, Method: req.Method, URL: req.URL.String()})
	}
	if dump {
		emit(requestEvent{
			Tool:    toolName,
			Event:   "request",
			Method:  req.Method,
			URL:     req.URL.String(),
			Host:    req.Host,
			Headers: sentHeaders(req),
			BodyLen: len(sp.Body),
		})
	}

	tr := &http.Transport{
		Proxy:              http.ProxyFromEnvironment,
		TLSClientConfig:    &tls.Config{InsecureSkipVerify: true}, // MITM autorizado, saida via proxy
		DisableCompression: true,                                  // nao injeta Accept-Encoding automatico
		ForceAttemptHTTP2:  false,                                 // mantem HTTP/1.1 cru
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // nao reenvia a requisicao assinada
		},
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		fail(fmt.Errorf("falha na conexao: %w", err))
	}
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBodyRead))
	resp.Body.Close()
	elapsed := time.Since(start).Milliseconds()
	if readErr != nil {
		// A resposta HTTP chegou: mantem codigo de saida 0 e reporta so o aviso.
		fmt.Fprintf(os.Stderr, "%s: aviso: leitura parcial do corpo: %v\n", toolName, readErr)
	}

	emit(resultEvent{
		Tool:      toolName,
		Status:    resp.StatusCode,
		RequestID: requestID(resp.Header),
		Body:      oneLine(string(data), maxBodyChars),
		BodyLen:   len(data),
		ElapsedMS: elapsed,
	})
}

func usage() {
	out := flag.CommandLine.Output()
	fmt.Fprintf(out, `%s - transportador HTTP raw para requisicoes ja assinadas (SigV4), via proxy, TLS sem verificacao.

Uso:
  %s [-spec ARQUIVO] [-dump] [-timeout 30s] [-json] [ARQUIVO]

Flags:
`, toolName, toolName)
	flag.PrintDefaults()
	fmt.Fprintf(out, `
Formato da spec (JSON):
  {"method":"POST","url":"https://servico.us-east-1.amazonaws.com/",
   "headers":{"Authorization":"AWS4-HMAC-SHA256 ...","X-Amz-Date":"20240101T000000Z",
              "Content-Type":"application/x-amz-json-1.1"},
   "body":"{}"}

Saida (sempre NDJSON em stdout, um objeto por linha):
  {"tool":"awsraw","status":200,"request_id":"...","body":"...","body_len":123,"elapsed_ms":45}
  {"tool":"awsraw","error":"..."}   -> codigo de saida 2

Exemplos:
  %s -spec /tmp/awsraw.json -dump
  HTTPS_PROXY=http://127.0.0.1:8080 %s -timeout 10s /tmp/awsraw.json
  %s -spec /tmp/awsraw.json -json
`, toolName, toolName, toolName)
}

func loadSpec(path string) (*spec, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("spec: %w", err)
	}
	var sp spec
	if err := json.Unmarshal(data, &sp); err != nil {
		return nil, fmt.Errorf("spec %s invalida: %w", path, err)
	}
	return &sp, nil
}

// buildRequest monta a requisicao preservando headers/corpo da spec.
// O unico header derivado e o Host, que vem sempre da URL.
func buildRequest(ctx context.Context, sp *spec) (*http.Request, error) {
	rawURL := strings.TrimSpace(sp.URL)
	if rawURL == "" {
		return nil, errors.New(`spec: campo "url" vazio`)
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("spec: url invalida: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("spec: url precisa ser https, veio %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, errors.New("spec: url sem host")
	}

	method := strings.ToUpper(strings.TrimSpace(sp.Method))
	switch method {
	case "":
		return nil, errors.New(`spec: campo "method" vazio`)
	case "GET", "POST":
		// ok
	default:
		return nil, fmt.Errorf("spec: method %q nao suportado (use GET ou POST)", sp.Method)
	}

	var body io.Reader
	if sp.Body != "" {
		body = strings.NewReader(sp.Body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, fmt.Errorf("spec: %w", err)
	}

	req.Header = make(http.Header, len(sp.Headers)+1)
	hasUserAgent := false
	for k, v := range sp.Headers {
		if strings.EqualFold(k, "host") {
			continue // Host vem sempre da URL
		}
		if strings.EqualFold(k, "user-agent") {
			hasUserAgent = true
		}
		req.Header[k] = []string{v}
	}
	if !hasUserAgent {
		// Valor vazio faz o net/http NAO injetar "User-Agent: Go-http-client/1.1".
		req.Header["User-Agent"] = []string{""}
	}
	if sp.Body != "" {
		req.ContentLength = int64(len(sp.Body))
	}
	req.Host = u.Host

	return req, nil
}

// sentHeaders devolve os headers que realmente vao na requisicao.
func sentHeaders(req *http.Request) map[string]string {
	out := make(map[string]string, len(req.Header)+1)
	for k, vs := range req.Header {
		if len(vs) == 0 {
			continue
		}
		if strings.EqualFold(k, "user-agent") && len(vs) == 1 && vs[0] == "" {
			continue // suprimido de proposito
		}
		out[k] = strings.Join(vs, ", ")
	}
	if req.ContentLength > 0 {
		out["Content-Length"] = strconv.FormatInt(req.ContentLength, 10)
	}
	return out
}

func requestID(h http.Header) string {
	for _, k := range []string{"x-amzn-requestid", "x-amz-request-id"} {
		if v := strings.TrimSpace(h.Get(k)); v != "" {
			return v
		}
	}
	return ""
}

// oneLine troca quebras/abas por espaco e corta em maxChars runes.
func oneLine(s string, maxChars int) string {
	s = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ", "\t", " ").Replace(s)
	r := []rune(s)
	if len(r) > maxChars {
		r = r[:maxChars]
	}
	return string(r)
}

func emit(v any) {
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(os.Stderr, "%s: falha ao escrever saida: %v\n", toolName, err)
	}
}

func fail(err error) {
	emit(errorEvent{Tool: toolName, Error: oneLine(err.Error(), maxBodyChars)})
	os.Exit(2)
}
