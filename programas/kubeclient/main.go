// kubeclient - cliente HTTP genérico com Bearer token (lido de arquivo) e TLS inseguro.
// Zero dependências externas: apenas a biblioteca padrão.
package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const version = "1.0"

// capture acumula até 'limit' bytes do corpo (limit <= 0 = sem limite) e conta o total lido.
type capture struct {
	limit int
	buf   bytes.Buffer
	total int64
}

func (c *capture) Write(p []byte) (int, error) {
	c.total += int64(len(p))
	if c.limit <= 0 {
		_, _ = c.buf.Write(p)
		return len(p), nil
	}
	if remain := c.limit - c.buf.Len(); remain > 0 {
		if len(p) > remain {
			_, _ = c.buf.Write(p[:remain])
		} else {
			_, _ = c.buf.Write(p)
		}
	}
	return len(p), nil
}

func (c *capture) truncated() bool { return c.total > int64(c.buf.Len()) }

type reqEvent struct {
	Event     string `json:"event"`
	Method    string `json:"method"`
	URL       string `json:"url"`
	Insecure  bool   `json:"insecure"`
	HasToken  bool   `json:"has_token"`
	BodyBytes int64  `json:"body_bytes"`
	Timeout   string `json:"timeout"`
	TS        string `json:"ts"`
}

type respEvent struct {
	Event         string `json:"event"`
	Status        int    `json:"status"`
	StatusText    string `json:"status_text"`
	ContentType   string `json:"content_type,omitempty"`
	ContentLength string `json:"content_length,omitempty"`
	AuditID       string `json:"audit_id,omitempty"`
	BytesShown    int    `json:"bytes_shown"`
	BytesRead     int64  `json:"bytes_read"`
	Truncated     bool   `json:"truncated"`
	SavedTo       string `json:"saved_to,omitempty"`
	SavedBytes    int64  `json:"saved_bytes,omitempty"`
	DurationMS    int64  `json:"duration_ms"`
	Body          string `json:"body"`
	TS            string `json:"ts"`
}

type errEvent struct {
	Event string `json:"event"`
	Stage string `json:"stage"`
	Error string `json:"error"`
	TS    string `json:"ts"`
}

type logger struct {
	json bool
	enc  *json.Encoder
}

func (l *logger) emit(v any) {
	if l.json && l.enc != nil {
		_ = l.enc.Encode(v)
	}
}

func (l *logger) fail(stage string, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if l.json && l.enc != nil {
		_ = l.enc.Encode(errEvent{
			Event: "error",
			Stage: stage,
			Error: msg,
			TS:    time.Now().UTC().Format(time.RFC3339Nano),
		})
		return
	}
	fmt.Fprintf(os.Stderr, "ERRO[%s]: %s\n", stage, msg)
}

func nowTS() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func bodyText(b []byte) string { return strings.ToValidUTF8(string(b), "\uFFFD") }

func main() { os.Exit(run()) }

func run() int {
	fs := flag.NewFlagSet("kubeclient", flag.ExitOnError)
	var (
		target      = fs.String("url", "", "URL completa do alvo (obrigatório), ex.: https://198.51.100.10:6443/api/v1/namespaces/default/pods")
		tokFile     = fs.String("tokfile", "", "arquivo com o bearer token; o conteúdo é normalizado com TrimSpace; se ficar vazio, nenhum header Authorization é enviado")
		method      = fs.String("method", "GET", "verbo HTTP (GET, POST, PUT, PATCH, DELETE, HEAD...)")
		bodyStr     = fs.String("body", "", "corpo da requisição como string literal")
		bodyFile    = fs.String("bodyfile", "", "lê o corpo da requisição deste arquivo; alternativa a -body (mutuamente exclusivo)")
		insecure    = fs.Bool("insecure", true, "não valida o certificado TLS do servidor (cert self-signed / sem IP SAN)")
		timeout     = fs.Duration("timeout", 30*time.Second, "timeout total da requisição (inclui leitura do corpo); 0 = sem timeout")
		savePath    = fs.String("save", "", "grava o corpo ÍNTEGRO da resposta neste arquivo")
		maxPrint    = fs.Int("max", 4000, "trunca o corpo impresso no stdout a N bytes (0 = sem limite)")
		contentType = fs.String("contenttype", "application/json", "Content-Type enviado quando há corpo (\"\" = não envia)")
		jsonOut     = fs.Bool("json", false, "emite NDJSON (um objeto JSON por linha) no stdout em vez de texto legível")
	)

	fs.Usage = func() {
		out := fs.Output()
		fmt.Fprintf(out, "kubeclient %s - cliente HTTP genérico com Bearer token e TLS inseguro\n\n", version)
		fmt.Fprintf(out, "Faz UMA requisição HTTP (sem seguir redirect), imprime STATUS, headers e corpo.\n")
		fmt.Fprintf(out, "O alvo vem sempre de -url; nada de host/serviço embutido.\n\n")
		fmt.Fprintf(out, "USO:\n  kubeclient -url <URL> [flags]\n\nFLAGS:\n")
		fs.PrintDefaults()
		fmt.Fprintf(out, "\nEXEMPLOS:\n")
		fmt.Fprintf(out, "  # GET simples com token de arquivo (apiserver com cert self-signed)\n")
		fmt.Fprintf(out, "  kubeclient -url https://198.51.100.10:6443/api/v1/namespaces/default/pods -tokfile ./token\n\n")
		fmt.Fprintf(out, "  # POST JSON (ex.: SelfSubjectAccessReview) com saída NDJSON\n")
		fmt.Fprintf(out, "  kubeclient -url https://198.51.100.10:6443/apis/authorization.k8s.io/v1/selfsubjectaccessreviews -tokfile ./token \\\n      -method POST -body '{\"apiVersion\":\"authorization.k8s.io/v1\",\"kind\":\"SelfSubjectAccessReview\",\"spec\":{\"resourceAttributes\":{\"namespace\":\"default\",\"verb\":\"list\",\"resource\":\"pods\"}}}' -json\n\n")
		fmt.Fprintf(out, "  # Baixa o corpo (ex.: logs) para arquivo e mostra tudo no stdout\n")
		fmt.Fprintf(out, "  kubeclient -url https://198.51.100.10:6443/api/v1/namespaces/default/pods/meu-pod/log -tokfile ./token -save ./pod.log -max 0\n\n")
		fmt.Fprintf(out, "SAIDA (stdout, sem -json):\n  STATUS <code>\n  Content-Type: ...\n  Content-Length: ...\n  Audit-Id: ...\n  <corpo truncado em -max>\n\n")
		fmt.Fprintf(out, "CODIGO DE SAIDA:\n  0 = houve resposta HTTP (qualquer status)\n  1 = erro de rede/IO (DNS, TLS, connect, timeout, corpo, arquivo)\n  2 = erro de uso\n")
	}

	_ = fs.Parse(os.Args[1:])

	// ---- validação de uso ----
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "erro: argumentos posicionais não são suportados (%q); informe o alvo em -url\n", fs.Args())
		return 2
	}
	if *target == "" {
		fmt.Fprintln(os.Stderr, "erro: -url é obrigatório")
		fs.Usage()
		return 2
	}
	u, err := url.Parse(*target)
	if err != nil || u.Scheme == "" || u.Host == "" {
		fmt.Fprintf(os.Stderr, "erro: -url inválida: %q\n", *target)
		return 2
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		fmt.Fprintf(os.Stderr, "erro: esquema não suportado %q (use http ou https)\n", u.Scheme)
		return 2
	}
	m := strings.ToUpper(strings.TrimSpace(*method))
	if m == "" {
		fmt.Fprintln(os.Stderr, "erro: -method não pode ser vazio")
		return 2
	}
	if *maxPrint < 0 {
		fmt.Fprintln(os.Stderr, "erro: -max deve ser >= 0 (0 = sem limite)")
		return 2
	}
	if *bodyStr != "" && *bodyFile != "" {
		fmt.Fprintln(os.Stderr, "erro: -body e -bodyfile são mutuamente exclusivos")
		return 2
	}

	lg := &logger{json: *jsonOut}
	if *jsonOut {
		lg.enc = json.NewEncoder(os.Stdout)
		lg.enc.SetEscapeHTML(false)
	}

	// ---- token ----
	var token string
	if *tokFile != "" {
		b, err := os.ReadFile(*tokFile)
		if err != nil {
			lg.fail("token", "não foi possível ler -tokfile %q: %v", *tokFile, err)
			return 1
		}
		token = strings.TrimSpace(string(b))
	}

	// ---- corpo da requisição ----
	var body []byte
	if *bodyFile != "" {
		b, err := os.ReadFile(*bodyFile)
		if err != nil {
			lg.fail("body", "não foi possível ler -bodyfile %q: %v", *bodyFile, err)
			return 1
		}
		body = b
	} else if *bodyStr != "" {
		body = []byte(*bodyStr)
	}

	var rdr io.Reader
	if len(body) > 0 {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(m, *target, rdr)
	if err != nil {
		lg.fail("request", "não foi possível montar a requisição: %v", err)
		return 2
	}
	req.Header.Set("User-Agent", "kubeclient/"+version)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if len(body) > 0 && *contentType != "" {
		req.Header.Set("Content-Type", *contentType)
	}

	// ---- cliente HTTP: proxy do ambiente, TLS inseguro opcional, sem redirect ----
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyFromEnvironment
	tr.ForceAttemptHTTP2 = true
	tr.TLSClientConfig = &tls.Config{
		InsecureSkipVerify: *insecure, //nolint:gosec // TLS inseguro é o objetivo explícito da ferramenta
		MinVersion:         tls.VersionTLS12,
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   *timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	lg.emit(reqEvent{
		Event:     "request",
		Method:    req.Method,
		URL:       req.URL.Redacted(),
		Insecure:  *insecure,
		HasToken:  token != "",
		BodyBytes: int64(len(body)),
		Timeout:   timeout.String(),
		TS:        nowTS(),
	})
	if !lg.json {
		fmt.Fprintf(os.Stderr, "REQ %s %s (insecure=%v token=%v body=%dB timeout=%s)\n",
			req.Method, req.URL.Redacted(), *insecure, token != "", len(body), timeout.String())
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		lg.fail("request", "%v", err)
		return 1
	}
	defer resp.Body.Close()

	// ---- leitura do corpo ----
	cap := &capture{limit: *maxPrint}
	var savedBytes int64
	if *savePath != "" {
		f, err := os.Create(*savePath)
		if err != nil {
			lg.fail("save", "não foi possível criar %q: %v", *savePath, err)
			return 1
		}
		n, cpErr := io.Copy(io.MultiWriter(f, cap), resp.Body)
		clErr := f.Close()
		savedBytes = n
		if cpErr != nil {
			lg.fail("body", "erro lendo o corpo da resposta: %v", cpErr)
			return 1
		}
		if clErr != nil {
			lg.fail("save", "erro fechando %q: %v", *savePath, clErr)
			return 1
		}
	} else {
		var src io.Reader = resp.Body
		if *maxPrint > 0 {
			// lê no máximo limite+1 para detectar truncamento sem baixar tudo
			src = io.LimitReader(resp.Body, int64(*maxPrint)+1)
		}
		if _, err := io.Copy(cap, src); err != nil {
			lg.fail("body", "erro lendo o corpo da resposta: %v", err)
			return 1
		}
	}
	truncated := cap.truncated()
	dur := time.Since(start)

	// ---- saída ----
	if lg.json {
		evt := respEvent{
			Event:         "response",
			Status:        resp.StatusCode,
			StatusText:    http.StatusText(resp.StatusCode),
			ContentType:   resp.Header.Get("Content-Type"),
			ContentLength: resp.Header.Get("Content-Length"),
			AuditID:       resp.Header.Get("Audit-Id"),
			BytesShown:    cap.buf.Len(),
			BytesRead:     cap.total,
			Truncated:     truncated,
			DurationMS:    dur.Milliseconds(),
			Body:          bodyText(cap.buf.Bytes()),
			TS:            nowTS(),
		}
		if *savePath != "" {
			evt.SavedTo = *savePath
			evt.SavedBytes = savedBytes
		}
		lg.emit(evt)
		return 0
	}

	fmt.Printf("STATUS %d\n", resp.StatusCode)
	for _, h := range []string{"Content-Type", "Content-Length", "Audit-Id"} {
		if v := resp.Header.Get(h); v != "" {
			fmt.Printf("%s: %s\n", h, v)
		}
	}
	fmt.Println()
	b := cap.buf.Bytes()
	if len(b) > 0 {
		_, _ = os.Stdout.Write(b)
		if b[len(b)-1] != '\n' {
			fmt.Println()
		}
	}
	if truncated {
		fmt.Fprintf(os.Stderr, "[corpo truncado: exibindo %d bytes (limite -max=%d)]\n", cap.buf.Len(), *maxPrint)
	}
	if *savePath != "" {
		fmt.Fprintf(os.Stderr, "[corpo salvo em %s (%d bytes)]\n", *savePath, savedBytes)
	}
	return 0
}
