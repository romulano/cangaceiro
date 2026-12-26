package proxy

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"cangaceiro/scope"
	"cangaceiro/store"
)

const (
	maxBodyRead   = 10 * 1024 * 1024
	maxBodyRecord = 64 * 1024
	idleTimeout   = 90 * time.Second
)

type Proxy struct {
	ca     *CA
	store  *store.Store
	client *http.Client

	upMu     sync.RWMutex
	upstream *url.URL

	// extra são cabeçalhos injetados em TODO request encaminhado (ex.: o header de
	// identificação exigido por programas de bug bounty). Vem de CANGACEIRO_EXTRA_HEADERS.
	extra [][2]string

	// scopeMu guarda o RETRATO de escopo que o proxy usa para marcar/bloquear
	// tráfego fora do alvo. É um ponteiro vivo para o scope.Scope da tarefa;
	// InScope já é guardado por RLock no próprio scope, então não há corrida.
	scopeMu   sync.RWMutex
	scope     *scope.Scope
	scopeMode scopeMode
}

// scopeMode define o que o proxy faz com tráfego fora do escopo autorizado.
type scopeMode int

const (
	scopeOff     scopeMode = iota // não confere escopo
	scopeMonitor                  // só MARCA requisições fora de escopo (padrão)
	scopeEnforce                  // BLOQUEIA o que não for pesquisa passiva (não-GET)
)

func New(ca *CA, st *store.Store) *Proxy {
	p := &Proxy{
		ca:    ca,
		store: st,
		client: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{
				DialContext:           (&net.Dialer{Timeout: 30 * time.Second}).DialContext,
				ForceAttemptHTTP2:     false,
				MaxIdleConns:          100,
				IdleConnTimeout:       60 * time.Second,
				TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
				TLSHandshakeTimeout:   15 * time.Second,
				ExpectContinueTimeout: time.Second,
				// Limita a espera pelo 1º byte do cabeçalho de resposta: um alvo que
				// completa o TCP/TLS mas trava antes de responder prenderia a conexão
				// para sempre. Não é um Client.Timeout global (esse cortaria downloads
				// grandes em streaming) — só o tempo até o cabeçalho.
				ResponseHeaderTimeout: 60 * time.Second,
			},
			Timeout: 0,
		},
	}
	p.client.Transport.(*http.Transport).Proxy = p.proxyFunc
	p.extra = parseExtraHeaders(os.Getenv("CANGACEIRO_EXTRA_HEADERS"))
	p.SetScopeModeFromEnv(os.Getenv("CANGACEIRO_PROXY_SCOPE"))
	return p
}

// parseExtraHeaders lê "Nome: valor" separados por ";;".
func parseExtraHeaders(s string) [][2]string {
	var out [][2]string
	for _, part := range strings.Split(s, ";;") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k != "" {
			out = append(out, [2]string{k, v})
		}
	}
	return out
}

// applyExtra injeta os cabeçalhos extras no request de saída.
func (p *Proxy) applyExtra(h http.Header) {
	for _, kv := range p.extra {
		h.Set(kv[0], kv[1])
	}
}

// SetScope troca o retrato de escopo que o proxy usa. Recebe o ponteiro vivo
// do scope.Scope da tarefa (não copia): InScope é guardado por RLock, sem
// corrida. Passar nil desliga a conferência (volta a não marcar nada).
func (p *Proxy) SetScope(sc *scope.Scope) {
	p.scopeMu.Lock()
	p.scope = sc
	p.scopeMu.Unlock()
}

// SetScopeModeFromEnv interpreta CANGACEIRO_PROXY_SCOPE: "off" desliga;
// "enforce"/"trava" bloqueia o que não for pesquisa passiva; qualquer outra
// coisa (inclusive vazio) é "monitor" — o padrão seguro, que só MARCA.
func (p *Proxy) SetScopeModeFromEnv(v string) {
	m := scopeMonitor
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "off", "0", "nao", "não", "desligado":
		m = scopeOff
	case "enforce", "trava", "travar", "bloquear", "block":
		m = scopeEnforce
	}
	p.scopeMu.Lock()
	p.scopeMode = m
	p.scopeMu.Unlock()
}

// scopeVerdict decide o destino de uma requisição à luz do escopo atual.
// offScope marca que o host não está no alvo autorizado; block pede recusa.
// Escopo vazio/inativo faz InScope devolver true, então nada é marcado.
// Em enforce, GET/HEAD/OPTIONS fora de escopo passam (pesquisa passiva, espelhando
// a brecha de pesquisa do portão); o resto, que tem efeito colateral, é barrado.
func (p *Proxy) scopeVerdict(host, method string) (offScope, block bool) {
	p.scopeMu.RLock()
	sc, mode := p.scope, p.scopeMode
	p.scopeMu.RUnlock()
	if mode == scopeOff || sc == nil || host == "" {
		return false, false
	}
	if sc.InScope(host) {
		return false, false
	}
	offScope = true
	if mode == scopeEnforce {
		switch strings.ToUpper(strings.TrimSpace(method)) {
		case "GET", "HEAD", "OPTIONS":
		default:
			block = true
		}
	}
	return offScope, block
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handlePlain(w, r)
}

func (p *Proxy) handlePlain(w http.ResponseWriter, r *http.Request) {
	host := hostOf(r.URL.Host, r.Host)
	offScope, block := p.scopeVerdict(host, r.Method)
	if block {
		blkSink := &capSink{limit: maxBodyRecord}
		io.Copy(blkSink, io.LimitReader(r.Body, maxBodyRead))
		r.Body.Close()
		p.recordBlocked(r.Method, r.URL.String(), host, r.Header, blkSink.prefix(), blkSink.total)
		http.Error(w, "fora do escopo autorizado (proxy em modo enforce)", http.StatusForbidden)
		return
	}

	reqSink := &capSink{limit: maxBodyRecord}
	// Amarra o upstream ao contexto do cliente: se o cliente desiste (ou o proxy
	// é encerrado), a requisição de saída é cancelada em vez de pendurar numa
	// goroutine com contexto Background.
	out, err := http.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), io.TeeReader(r.Body, reqSink))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	out.ContentLength = r.ContentLength
	copyHeaders(out.Header, r.Header)
	stripHopByHop(out.Header)
	p.applyExtra(out.Header)

	resp, err := p.client.Do(out)
	r.Body.Close()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	copyHeaders(w.Header(), resp.Header)
	stripHopByHop(w.Header())
	w.WriteHeader(resp.StatusCode)
	// O cliente recebe o corpo INTEIRO (streaming, sem corte); o sink retém só
	// um prefixo para o registro. Isto desfaz o corte de 10 MB que corrompia
	// downloads (4.6).
	respSink := &capSink{limit: maxBodyRecord}
	io.Copy(w, io.TeeReader(resp.Body, respSink))

	p.record(r.Method, r.URL.String(), host, resp.StatusCode, r.Header, reqSink.prefix(), reqSink.total, resp.Header, respSink.prefix(), respSink.total, offScope)
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "sem hijack", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}

	hostname := host
	if h, _, e := net.SplitHostPort(host); e == nil {
		hostname = h
	}

	tlsConf := &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := hello.ServerName
			if name == "" {
				name = hostname
			}
			l, err := p.ca.leafFor(name)
			if err != nil {
				return nil, err
			}
			return &tls.Certificate{Certificate: l.certDER, PrivateKey: l.key}, nil
		},
	}

	tlsConn := tls.Server(clientConn, tlsConf)
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()

	// Contexto do túnel, derivado do cliente e cancelado quando este handler
	// retorna: amarra as requisições upstream ao tempo de vida do túnel (antes
	// usavam context.Background(), então um upstream travado nunca era abortado).
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	br := bufio.NewReader(tlsConn)
	for {
		tlsConn.SetReadDeadline(time.Now().Add(idleTimeout))
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		tlsConn.SetReadDeadline(time.Time{})

		url := "https://" + upstreamAuthority(host) + req.URL.RequestURI()

		offScope, block := p.scopeVerdict(hostname, req.Method)
		if block {
			blkSink := &capSink{limit: maxBodyRecord}
			io.Copy(blkSink, io.LimitReader(req.Body, maxBodyRead))
			req.Body.Close()
			p.recordBlocked(req.Method, url, hostname, req.Header, blkSink.prefix(), blkSink.total)
			writeForbidden(tlsConn)
			return
		}

		reqSink := &capSink{limit: maxBodyRecord}
		out, err := http.NewRequestWithContext(ctx, req.Method, url, io.TeeReader(req.Body, reqSink))
		if err != nil {
			writeError(tlsConn, err)
			return
		}
		out.ContentLength = req.ContentLength
		copyHeaders(out.Header, req.Header)
		stripHopByHop(out.Header)
		p.applyExtra(out.Header)

		resp, err := p.client.Do(out)
		req.Body.Close()
		if err != nil {
			writeError(tlsConn, err)
			return
		}

		// Preserva o enquadramento ORIGINAL (Content-Length do upstream, ou
		// chunked quando o tamanho é desconhecido) e streama o corpo real ao
		// cliente via resp.Write, teando um prefixo para o registro — sem o corte
		// de 10 MB que corrompia downloads (4.6).
		respSink := &capSink{limit: maxBodyRecord}
		// Guarda o corpo REAL para fechá-lo depois: envolvê-lo num NopCloser e
		// fechar só o NopCloser (como antes) vazava a conexão upstream quando o
		// resp.Write ao cliente falhava no meio do streaming.
		origBody := resp.Body
		resp.Body = io.NopCloser(io.TeeReader(origBody, respSink))
		keepAlive := !req.Close && resp.StatusCode != http.StatusSwitchingProtocols
		resp.Close = !keepAlive
		writeErr := resp.Write(tlsConn)
		origBody.Close()

		p.record(req.Method, url, hostname, resp.StatusCode, req.Header, reqSink.prefix(), reqSink.total, resp.Header, respSink.prefix(), respSink.total, offScope)

		if writeErr != nil {
			return
		}
		if !keepAlive {
			return
		}
	}
}

// upstreamAuthority remove a porta padrão (:443) da autoridade do CONNECT antes
// de montar a URL de upstream. Sem isso, em HTTP/1.1 o header sai como
// "Host: host:443" literal, e um balanceador que roteia por hdr(host) exato
// (ex.: HAProxy com vhost ACL) não casa, cai no default_backend vazio e devolve
// 503 "No server is available" — indistinguível de alvo fora do ar. Portas
// não-padrão (ex.: :8443) e hosts sem porta passam intactos; IPv6 mantém os
// colchetes exigidos pela sintaxe de URL.
func upstreamAuthority(host string) string {
	h, port, err := net.SplitHostPort(host)
	if err != nil || port != "443" {
		return host
	}
	if strings.Contains(h, ":") {
		return "[" + h + "]"
	}
	return h
}

func (p *Proxy) record(method, url, host string, status int, reqH http.Header, reqBody []byte, reqTotal int64, respH http.Header, respBody []byte, respTotal int64, offScope bool) {
	if p.store == nil {
		return
	}
	trunc := reqTotal > int64(len(reqBody)) || respTotal > int64(len(respBody))
	p.store.SaveTraffic(store.Traffic{
		Method:      method,
		URL:         url,
		Host:        host,
		Status:      status,
		ReqHeaders:  flattenHeaders(reqH),
		ReqBody:     recBody(reqBody, reqTotal),
		RespHeaders: flattenHeaders(respH),
		RespBody:    recBodyDecoded(respH, respBody, respTotal),
		RespLen:     int(respTotal),
		Truncated:   trunc,
		OffScope:    offScope,
	})
}

// recordBlocked grava uma requisição que o proxy RECUSOU por estar fora do
// escopo (modo enforce). Não houve upstream: status 403 sintético, corpo de
// resposta explicativo e OffScope marcado, para o operador ver o que foi tentado.
func (p *Proxy) recordBlocked(method, url, host string, reqH http.Header, reqBody []byte, reqTotal int64) {
	if p.store == nil {
		return
	}
	p.store.SaveTraffic(store.Traffic{
		Method:     method,
		URL:        url,
		Host:       host,
		Status:     http.StatusForbidden,
		ReqHeaders: flattenHeaders(reqH),
		ReqBody:    recBody(reqBody, reqTotal),
		RespBody:   "[bloqueado pelo proxy: host fora do escopo autorizado (modo enforce)]",
		Truncated:  reqTotal > int64(len(reqBody)),
		OffScope:   true,
	})
}

// capSink é um io.Writer que guarda só os primeiros `limit` bytes e conta o
// TOTAL que passou. Usado como destino de um io.TeeReader: o corpo real segue
// inteiro para o cliente (sem corte), e o sink retém um PREFIXO barato para o
// registro forense, sabendo o tamanho verdadeiro para marcar o que foi cortado.
type capSink struct {
	limit int
	buf   bytes.Buffer
	total int64
}

func (c *capSink) Write(p []byte) (int, error) {
	c.total += int64(len(p))
	if room := c.limit - c.buf.Len(); room > 0 {
		if len(p) <= room {
			c.buf.Write(p)
		} else {
			c.buf.Write(p[:room])
		}
	}
	return len(p), nil
}

func (c *capSink) prefix() []byte { return c.buf.Bytes() }

// recBody monta o corpo gravado: o prefixo retido e, se o corpo real foi maior,
// um aviso com os tamanhos — para o operador nunca confundir corte com conteúdo.
func recBody(prefix []byte, total int64) string {
	if total > int64(len(prefix)) {
		return string(prefix) + fmt.Sprintf("…[truncado na gravação: %d de %d bytes; o cliente recebeu o corpo inteiro]", len(prefix), total)
	}
	return string(prefix)
}

// recBodyDecoded é o recBody da RESPOSTA, mas legível: quando o alvo respondeu
// comprimido (gzip/deflate), grava o texto descomprimido. Só a CÓPIA gravada muda —
// o cliente continua recebendo os bytes originais. Sem isto o binário virava texto
// inválido no JSONL (bytes trocados por U+FFFD) e a resposta se perdia de vez.
// O descomprimido também para em maxBodyRecord: uma bomba de compressão não infla o
// registro. Codificação desconhecida (br, zstd) ou corpo inválido: grava como veio.
func recBodyDecoded(h http.Header, prefix []byte, total int64) string {
	dec, whole, ok := decodeBody(h.Get("Content-Encoding"), prefix)
	if !ok {
		return recBody(prefix, total)
	}
	if !whole || total > int64(len(prefix)) {
		return string(dec) + fmt.Sprintf("…[truncado na gravação: %d bytes descomprimidos de uma resposta comprimida de %d; o cliente recebeu o corpo inteiro]", len(dec), total)
	}
	return string(dec)
}

// decodeBody descomprime até maxBodyRecord bytes. whole=false quando sobrou conteúdo
// (limite atingido ou corpo cortado no meio); ok=false quando não deu para decodificar nada.
func decodeBody(enc string, b []byte) (out []byte, whole, ok bool) {
	if len(b) == 0 {
		return nil, false, false
	}
	var rd io.Reader
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil, false, false
		}
		rd = zr
	case "deflate":
		// Na prática "deflate" vem com cabeçalho zlib (RFC) ou cru.
		if zr, err := zlib.NewReader(bytes.NewReader(b)); err == nil {
			rd = zr
		} else {
			rd = flate.NewReader(bytes.NewReader(b))
		}
	default:
		return nil, false, false
	}
	out, err := io.ReadAll(io.LimitReader(rd, maxBodyRecord+1))
	if len(out) == 0 && err != nil {
		return nil, false, false
	}
	if len(out) > maxBodyRecord {
		return out[:maxBodyRecord], false, true
	}
	return out, err == nil, true
}

func flattenHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		out[k] = strings.Join(v, ", ")
	}
	return out
}

func copyHeaders(dst, src http.Header) {
	for k, vs := range src {
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

var hopByHop = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func stripHopByHop(h http.Header) {
	for _, k := range hopByHop {
		h.Del(k)
	}
}

func hostOf(urlHost, reqHost string) string {
	h := urlHost
	if h == "" {
		h = reqHost
	}
	if hn, _, e := net.SplitHostPort(h); e == nil {
		return hn
	}
	return h
}

func writeError(w io.Writer, err error) {
	resp := "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\nContent-Length: " +
		itoa(len(err.Error())) + "\r\n\r\n" + err.Error()
	w.Write([]byte(resp))
}

// writeForbidden responde 403 dentro do túnel TLS quando o proxy barra um host
// fora do escopo (modo enforce) e fecha a conexão (Connection: close).
func writeForbidden(w io.Writer) {
	body := "fora do escopo autorizado (proxy em modo enforce)"
	resp := "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\nContent-Length: " +
		itoa(len(body)) + "\r\n\r\n" + body
	w.Write([]byte(resp))
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
