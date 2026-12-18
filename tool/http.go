package tool

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type HTTP struct {
	client *http.Client
}

func NewHTTP(proxyURL, caCertPath string) (*HTTP, error) {
	tr := &http.Transport{TLSHandshakeTimeout: 15 * time.Second}
	if proxyURL != "" {
		u, err := url.Parse(proxyURL)
		if err != nil {
			return nil, err
		}
		tr.Proxy = http.ProxyURL(u)
	}
	if caCertPath != "" {
		pem, err := os.ReadFile(caCertPath)
		if err == nil {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(pem) {
				tr.TLSClientConfig = &tls.Config{RootCAs: pool}
			}
		}
	}
	return &HTTP{client: &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

type httpArgs struct {
	Method         string            `json:"method"`
	URL            string            `json:"url"`
	Headers        map[string]string `json:"headers"`
	Body           json.RawMessage   `json:"body"`
	TimeoutSeconds int               `json:"timeout_seconds"`
}

func requestBody(raw json.RawMessage) (io.Reader, string, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return nil, "", nil
	}
	if raw[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, "", fmt.Errorf("body (string) inválido: %w", err)
		}
		return strings.NewReader(s), "", nil
	}
	ct := ""
	if raw[0] == '{' || raw[0] == '[' {
		ct = "application/json"
	}
	return bytes.NewReader(raw), ct, nil
}

func (h *HTTP) Name() string { return "http_request" }

func (h *HTTP) Description() string {
	return "Faz uma requisição HTTP(S) e devolve status, cabeçalhos e corpo da resposta. " +
		"O tráfego é gravado pelo proxy. Use para interagir com APIs/endpoints do alvo autorizado."
}

func (h *HTTP) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "method": {"type": "string", "description": "GET, POST, etc. Padrão GET."},
    "url": {"type": "string", "description": "URL completa (http:// ou https://)."},
    "headers": {"type": "object", "description": "Cabeçalhos extras (chave/valor).", "additionalProperties": {"type": "string"}},
    "body": {"description": "Corpo da requisição (opcional). STRING = enviada como está (ex.: \"a=1&b=2\", XML). OBJETO/array JSON = enviado como JSON, com Content-Type application/json automático (ex.: {\"url\":\"http://...\"})."},
    "timeout_seconds": {"type": "integer", "description": "Tempo máximo (padrão 30)."}
  },
  "required": ["url"]
}`)
}

func (h *HTTP) Run(ctx context.Context, raw json.RawMessage) (string, error) {
	var a httpArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("argumentos inválidos: %w", err)
	}
	if a.URL == "" {
		return "", fmt.Errorf("url vazia")
	}
	if a.Method == "" {
		a.Method = "GET"
	}
	timeout := 30 * time.Second
	if a.TimeoutSeconds > 0 {
		timeout = time.Duration(a.TimeoutSeconds) * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	body, autoCT, err := requestBody(a.Body)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(cctx, strings.ToUpper(a.Method), a.URL, body)
	if err != nil {
		return "", err
	}
	for k, v := range a.Headers {
		req.Header.Set(k, v)
	}
	if autoCT != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", autoCT)
	}

	resp, err := h.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("falha na requisição: %w", err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))

	var sb strings.Builder
	fmt.Fprintf(&sb, "%s %s\n", resp.Proto, resp.Status)
	for k, v := range resp.Header {
		fmt.Fprintf(&sb, "%s: %s\n", k, strings.Join(v, ", "))
	}
	sb.WriteString("\n")
	sb.Write(respBody)
	if len(respBody) == 256*1024 {
		sb.WriteString("\n…[corpo truncado em 256 KiB]")
	}
	return sb.String(), nil
}
