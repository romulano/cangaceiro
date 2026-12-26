// awssig: cliente AWS SigV4 com TLS inseguro (para proxy MITM autorizado).
// Distingue erro de autenticacao (HTTP recebido, ex. 403) de bloqueio de egress (falha de conexao).
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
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
)

const (
	algorithm = "AWS4-HMAC-SHA256"
	bodyLimit = 2000
)

type options struct {
	service  string
	region   string
	host     string
	method   string
	path     string
	query    string
	body     string
	ctype    string
	ctypeSet bool
	target   string
	key      string
	secret   string
	token    string
	jsonOut  bool
	raw      bool
	timeout  time.Duration
}

type result struct {
	Tool      string  `json:"tool"`
	Method    string  `json:"method"`
	URL       string  `json:"url"`
	Status    int     `json:"status"`
	RequestID string  `json:"request_id"`
	Body      string  `json:"body"`
	BodyLen   int     `json:"body_len"`
	ElapsedMs int64   `json:"elapsed_ms"`
	Headers   http.Header `json:"headers,omitempty"`
}

type netErr struct {
	Tool    string `json:"tool"`
	URL     string `json:"url"`
	Error   string `json:"error"`
}

func main() {
	opts, err := parseFlags(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "awssig: %v\n\n", err)
		flag.Usage()
		os.Exit(1)
	}

	code := run(opts)
	os.Exit(code)
}

func parseFlags(args []string) (*options, error) {
	o := &options{}
	fs := flag.NewFlagSet("awssig", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	fs.StringVar(&o.service, "service", "sts", "Servico AWS alvo (ex.: ssm, iam, sts, ec2, s3, secretsmanager, lambda).")
	fs.StringVar(&o.region, "region", "us-east-1", "Regiao AWS usada na assinatura e no host default (ex.: us-east-1).")
	fs.StringVar(&o.host, "host", "", "Override do host/URL base (ex.: proxy.local:8443 ou https://host). Default: <service>.<region>.amazonaws.com.")
	fs.StringVar(&o.method, "method", "POST", "Metodo HTTP: GET ou POST.")
	fs.StringVar(&o.path, "path", "/", "Caminho da requisicao (ex.: /).")
	fs.StringVar(&o.query, "query", "", "Query string canonica, sem '?' (ex.: 'Action=GetCallerIdentity&Version=2011-06-15').")
	fs.StringVar(&o.body, "body", "", "Corpo da requisicao (string).")
	fs.StringVar(&o.ctype, "ctype", "", "Content-Type. Default: application/x-amz-json-1.1 se -target, senao application/x-www-form-urlencoded.")
	fs.StringVar(&o.target, "target", "", "Valor do header X-Amz-Target (ex.: AmazonSSM.GetParameters).")
	fs.StringVar(&o.key, "key", "", "AWS access key ID (default: env AWS_ACCESS_KEY_ID).")
	fs.StringVar(&o.secret, "secret", "", "AWS secret access key (default: env AWS_SECRET_ACCESS_KEY).")
	fs.StringVar(&o.token, "token", "", "AWS session token opcional (default: env AWS_SESSION_TOKEN).")
	fs.BoolVar(&o.jsonOut, "json", false, "Saida NDJSON (um objeto JSON por linha).")
	fs.BoolVar(&o.raw, "raw", false, "Imprime tambem todos os headers da resposta.")
	fs.DurationVar(&o.timeout, "timeout", 30*time.Second, "Timeout total da requisicao (ex.: 10s, 1m).")

	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "awssig - cliente AWS SigV4 com TLS inseguro (proxy MITM autorizado)\n\n")
		fmt.Fprintf(fs.Output(), "USO:\n  awssig [flags]\n\nFLAGS:\n")
		fs.PrintDefaults()
		fmt.Fprintf(fs.Output(), "\nAMBIENTE:\n  AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN (credenciais)\n")
		fmt.Fprintf(fs.Output(), "  HTTPS_PROXY / HTTP_PROXY / NO_PROXY (proxy respeitado via http.ProxyFromEnvironment)\n")
		fmt.Fprintf(fs.Output(), "\nSAIDA:\n  Humana: STATUS <http> REQUESTID <id> BODY <ate 2000 chars>\n")
		fmt.Fprintf(fs.Output(), "  Erro de rede: NETERR <err> e exit 2. Resposta HTTP recebida: exit 0.\n")
		fmt.Fprintf(fs.Output(), "\nEXEMPLOS:\n")
		fmt.Fprintf(fs.Output(), "  awssig -service sts -target '' -query 'Action=GetCallerIdentity&Version=2011-06-15'\n")
		fmt.Fprintf(fs.Output(), "  awssig -service ssm -target AmazonSSM.GetParameters -body '{\"Names\":[\"/x\"]}' -json\n")
		fmt.Fprintf(fs.Output(), "  awssig -service s3 -method GET -path / -host s3.amazonaws.com -raw\n")
	}

	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "ctype" {
			o.ctypeSet = true
		}
	})

	if fs.NArg() > 0 {
		return nil, fmt.Errorf("argumentos posicionais nao suportados: %v (use -host para alvo)", fs.Args())
	}

	o.method = strings.ToUpper(strings.TrimSpace(o.method))
	if o.method == "" {
		o.method = "POST"
	}
	if o.method != "GET" && o.method != "POST" {
		return nil, fmt.Errorf("-method deve ser GET ou POST, recebido %q", o.method)
	}
	if strings.TrimSpace(o.service) == "" {
		return nil, fmt.Errorf("-service nao pode ser vazio")
	}
	if !o.ctypeSet || o.ctype == "" {
		if o.target != "" {
			o.ctype = "application/x-amz-json-1.1"
		} else {
			o.ctype = "application/x-www-form-urlencoded"
		}
	}
	if o.key == "" {
		o.key = os.Getenv("AWS_ACCESS_KEY_ID")
	}
	if o.secret == "" {
		o.secret = os.Getenv("AWS_SECRET_ACCESS_KEY")
	}
	if o.token == "" {
		o.token = os.Getenv("AWS_SESSION_TOKEN")
	}
	if o.key == "" || o.secret == "" {
		return nil, fmt.Errorf("credenciais ausentes: use -key/-secret ou AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY")
	}
	if o.timeout <= 0 {
		return nil, fmt.Errorf("-timeout deve ser positivo")
	}
	if o.path == "" {
		o.path = "/"
	}
	if !strings.HasPrefix(o.path, "/") {
		o.path = "/" + o.path
	}
	o.query = strings.TrimPrefix(o.query, "?")

	return o, nil
}

// buildURL monta a URL final, normalizando host/store base e mantendo o path/query assinados.
func buildURL(o *options) (string, string, error) {
	host := o.host
	if host == "" {
		host = fmt.Sprintf("%s.%s.amazonaws.com", o.service, o.region)
	}

	base := host
	if !strings.Contains(base, "://") {
		base = "https://" + base
	}
	u, err := url.Parse(base)
	if err != nil {
		return "", "", fmt.Errorf("host invalido %q: %w", host, err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", "", fmt.Errorf("scheme nao suportado em -host: %q", u.Scheme)
	}

	basePath := strings.TrimSuffix(u.Path, "/")
	finalPath := basePath + o.path
	u.Path = finalPath
	u.RawQuery = o.query
	u.Fragment = ""
	if u.Host == "" {
		return "", "", fmt.Errorf("host vazio em -host %q", host)
	}
	return u.String(), u.Host, nil
}

func run(o *options) int {
	fullURL, hostHdr, err := buildURL(o)
	if err != nil {
		fmt.Fprintf(os.Stderr, "awssig: %v\n", err)
		return 1
	}

	signingURL := *mustParse(fullURL)
	signingURL.RawQuery = canonicalQuery(o.query)
	canonicalURI := uriEncodePath(signingURL.EscapedPath())

	payloadHash := sha256Hex([]byte(o.body))
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	headers := buildSignedHeaders(o, hostHdr, payloadHash, amzDate)
	canonicalRequest := buildCanonicalRequest(o.method, canonicalURI, signingURL.RawQuery, headers, payloadHash)

	credScope := strings.Join([]string{dateStamp, o.region, o.service, "aws4_request"}, "/")
	stringToSign := strings.Join([]string{
		algorithm,
		amzDate,
		credScope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")

	signingKey := signKey(o.secret, dateStamp, o.region, o.service)
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))
	authz := fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		algorithm, o.key, credScope, signedHeadersList(headers), signature)

	var bodyReader io.Reader
	if o.body != "" {
		bodyReader = bytes.NewReader([]byte(o.body))
	}
	req, err := http.NewRequest(o.method, fullURL, bodyReader)
	if err != nil {
		fmt.Fprintf(os.Stderr, "awssig: montar requisicao: %v\n", err)
		return 1
	}
	for k, v := range parseHeaderBlock(headers) {
		for _, vv := range v {
			req.Header.Set(k, vv)
		}
	}
	req.Header.Set("Authorization", authz)
	req.Host = hostHdr

	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // saida via proxy MITM autorizado
			MinVersion:         tls.VersionTLS12,
		},
		ForceAttemptHTTP2: false,
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   o.timeout,
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		emitNetErr(o, fullURL, err)
		return 2
	}
	defer resp.Body.Close()

	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	elapsed := time.Since(start).Milliseconds()
	if readErr != nil {
		emitNetErr(o, fullURL, fmt.Errorf("lendo corpo: %w", readErr))
		return 2
	}

	requestID := firstNonEmpty(
		resp.Header.Get("x-amzn-requestid"),
		resp.Header.Get("x-amz-request-id"),
		resp.Header.Get("X-Amz-Request-Id"),
		resp.Header.Get("x-amz-id-2"),
	)

	bodyPreview := sanitize(string(raw))
	if len(bodyPreview) > bodyLimit {
		bodyPreview = bodyPreview[:bodyLimit]
	}

	if o.jsonOut {
		r := result{
			Tool:      "awssig",
			Method:    o.method,
			URL:       fullURL,
			Status:    resp.StatusCode,
			RequestID: requestID,
			Body:      bodyPreview,
			BodyLen:   len(raw),
			ElapsedMs: elapsed,
		}
		if o.raw {
			r.Headers = resp.Header
		}
		enc := json.NewEncoder(os.Stdout)
		_ = enc.Encode(r)
		printStatusLine(o, resp.StatusCode, requestID, bodyPreview, resp.Header)
		return 0
	}

	printStatusLine(o, resp.StatusCode, requestID, bodyPreview, resp.Header)
	return 0
}

func emitNetErr(o *options, fullURL string, err error) {
	msg := err.Error()
	if o.jsonOut {
		enc := json.NewEncoder(os.Stdout)
		_ = enc.Encode(netErr{Tool: "awssig", URL: fullURL, Error: msg})
		return
	}
	fmt.Fprintf(os.Stdout, "NETERR %s\n", msg)
}

func printStatusLine(o *options, status int, requestID, body string, hdr http.Header) {
	if !o.jsonOut {
		fmt.Printf("STATUS %d REQUESTID %s BODY %s\n", status, dashIfEmpty(requestID), body)
	}
	if o.raw {
		keys := make([]string, 0, len(hdr))
		for k := range hdr {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if o.jsonOut {
				continue
			}
			fmt.Printf("HDR %s: %s\n", k, strings.Join(hdr.Values(k), ", "))
		}
	}
}

// buildSignedHeaders devolve o bloco de headers canonicos (linhas "k:v\n") para assinatura em ordem alfabetica.
func buildSignedHeaders(o *options, host, payloadHash, amzDate string) string {
	type kv struct{ k, v string }
	h := []kv{
		{"host", host},
		{"x-amz-content-sha256", payloadHash},
		{"x-amz-date", amzDate},
	}
	if o.ctype != "" {
		h = append(h, kv{"content-type", o.ctype})
	}
	if o.target != "" {
		h = append(h, kv{"x-amz-target", o.target})
	}
	if o.token != "" {
		h = append(h, kv{"x-amz-security-token", o.token})
	}
	sort.Slice(h, func(i, j int) bool { return h[i].k < h[j].k })

	var b strings.Builder
	for _, e := range h {
		b.WriteString(e.k)
		b.WriteByte(':')
		b.WriteString(collapseSpaces(e.v))
		b.WriteByte('\n')
	}
	return b.String()
}

func signedHeadersList(headerBlock string) string {
	lines := strings.Split(strings.TrimRight(headerBlock, "\n"), "\n")
	names := make([]string, 0, len(lines))
	for _, ln := range lines {
		if i := strings.Index(ln, ":"); i > 0 {
			names = append(names, ln[:i])
		}
	}
	return strings.Join(names, ";")
}

// buildCanonicalRequest monta o canonical request SigV4. O bloco 'headers' ja termina
// em '\n'; juntar com '\n' preserva a linha em branco exigida antes de SignedHeaders.
func buildCanonicalRequest(method, canonicalURI, canonicalQuery, headers, payloadHash string) string {
	return strings.Join([]string{
		method,
		canonicalURI,
		canonicalQuery,
		headers,
		signedHeadersList(headers),
		payloadHash,
	}, "\n")
}

func parseHeaderBlock(headerBlock string) http.Header {
	h := http.Header{}
	for _, ln := range strings.Split(strings.TrimRight(headerBlock, "\n"), "\n") {
		if ln == "" {
			continue
		}
		i := strings.Index(ln, ":")
		if i <= 0 {
			continue
		}
		h.Set(ln[:i], ln[i+1:])
	}
	return h
}

func canonicalQuery(raw string) string {
	if raw == "" {
		return ""
	}
	vals, err := url.ParseQuery(raw)
	if err != nil {
		return raw
	}
	type pair struct{ k, v string }
	pairs := make([]pair, 0, 8)
	for k, vs := range vals {
		for _, v := range vs {
			pairs = append(pairs, pair{uriEncode(k, true), uriEncode(v, true)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	parts := make([]string, 0, len(pairs))
	for _, p := range pairs {
		parts = append(parts, p.k+"="+p.v)
	}
	return strings.Join(parts, "&")
}

// uriEncode segue as regras SigV4 (RFC 3986, espaco como %20).
func uriEncode(s string, encodeSlash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~':
			b.WriteByte(c)
		case c == '/' && !encodeSlash:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// uriEncodePath normaliza cada segmento do path ja escapado preservando as '/'.
func uriEncodePath(escapedPath string) string {
	if escapedPath == "" {
		return "/"
	}
	segs := strings.Split(escapedPath, "/")
	for i, s := range segs {
		if s == "" {
			continue
		}
		if u, err := url.PathUnescape(s); err == nil {
			segs[i] = uriEncode(u, true)
		} else {
			segs[i] = uriEncode(s, true)
		}
	}
	out := strings.Join(segs, "/")
	if !strings.HasPrefix(out, "/") {
		out = "/" + out
	}
	return out
}

func collapseSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func sanitize(s string) string {
	r := strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ", "\t", " ")
	s = r.Replace(s)
	s = strings.Join(strings.Fields(s), " ")
	return s
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func signKey(secret, date, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(date))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func mustParse(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		return &url.URL{}
	}
	return u
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func dashIfEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
