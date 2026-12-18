package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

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
}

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
			},
			Timeout: 0,
		},
	}
	p.client.Transport.(*http.Transport).Proxy = p.proxyFunc
	p.extra = parseExtraHeaders(os.Getenv("CANGACEIRO_EXTRA_HEADERS"))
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

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handlePlain(w, r)
}

func (p *Proxy) handlePlain(w http.ResponseWriter, r *http.Request) {
	reqBody := readCapped(r.Body)
	r.Body.Close()

	out, err := http.NewRequest(r.Method, r.URL.String(), bytes.NewReader(reqBody))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	copyHeaders(out.Header, r.Header)
	stripHopByHop(out.Header)
	p.applyExtra(out.Header)

	resp, err := p.client.Do(out)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	respBody := readCapped(resp.Body)

	p.record(r.Method, r.URL.String(), hostOf(r.URL.Host, r.Host), resp.StatusCode, r.Header, reqBody, resp.Header, respBody)

	copyHeaders(w.Header(), resp.Header)
	stripHopByHop(w.Header())
	w.WriteHeader(resp.StatusCode)
	w.Write(respBody)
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

	br := bufio.NewReader(tlsConn)
	for {
		tlsConn.SetReadDeadline(time.Now().Add(idleTimeout))
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		tlsConn.SetReadDeadline(time.Time{})

		reqBody := readCapped(req.Body)
		req.Body.Close()

		url := "https://" + upstreamAuthority(host) + req.URL.RequestURI()
		out, err := http.NewRequestWithContext(context.Background(), req.Method, url, bytes.NewReader(reqBody))
		if err != nil {
			writeError(tlsConn, err)
			return
		}
		copyHeaders(out.Header, req.Header)
		stripHopByHop(out.Header)
		p.applyExtra(out.Header)

		resp, err := p.client.Do(out)
		if err != nil {
			writeError(tlsConn, err)
			return
		}
		respBody := readCapped(resp.Body)
		resp.Body.Close()

		p.record(req.Method, url, hostname, resp.StatusCode, req.Header, reqBody, resp.Header, respBody)

		resp.Body = io.NopCloser(bytes.NewReader(respBody))
		resp.ContentLength = int64(len(respBody))
		resp.TransferEncoding = nil
		resp.Header.Del("Transfer-Encoding")
		resp.Header.Set("Content-Length", itoa(len(respBody)))
		keepAlive := !req.Close && resp.StatusCode != http.StatusSwitchingProtocols
		resp.Close = !keepAlive
		if err := resp.Write(tlsConn); err != nil {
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

func (p *Proxy) record(method, url, host string, status int, reqH http.Header, reqBody []byte, respH http.Header, respBody []byte) {
	if p.store == nil {
		return
	}
	trunc := len(respBody) > maxBodyRecord || len(reqBody) > maxBodyRecord
	p.store.SaveTraffic(store.Traffic{
		Method:      method,
		URL:         url,
		Host:        host,
		Status:      status,
		ReqHeaders:  flattenHeaders(reqH),
		ReqBody:     capStr(reqBody),
		RespHeaders: flattenHeaders(respH),
		RespBody:    capStr(respBody),
		RespLen:     len(respBody),
		Truncated:   trunc,
	})
}

func readCapped(r io.Reader) []byte {
	if r == nil {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(r, maxBodyRead))
	return b
}

func capStr(b []byte) string {
	if len(b) > maxBodyRecord {
		return string(b[:maxBodyRecord]) + "…[truncado]"
	}
	return string(b)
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
