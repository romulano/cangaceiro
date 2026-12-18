package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

type resultado struct {
	N       int
	Fonte   int
	Rodada  int
	Status  int
	Len     int
	Corpo   []byte
	Cabec   http.Header
	Erro    string
	Espera  time.Duration
	Total   time.Duration
	Enviado time.Duration
}

func conectar(r *Req, o *opcoes, alpn []string) (net.Conn, error) {
	d := net.Dialer{Timeout: o.timeout}
	c, err := d.Dial("tcp", r.addr())
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
	}
	if r.Scheme != "https" {
		return c, nil
	}
	tc := tls.Client(c, &tls.Config{
		ServerName:         r.hostSemPorta(),
		InsecureSkipVerify: o.inseguro,
		NextProtos:         alpn,
	})
	tc.SetDeadline(time.Now().Add(o.timeout))
	if err := tc.Handshake(); err != nil {
		c.Close()
		return nil, err
	}
	tc.SetDeadline(time.Time{})
	return tc, nil
}

func rodarGate(reqs []*Req, o *opcoes) []resultado {
	res := make([]resultado, o.n)

	var proxyFn func(*http.Request) (*url.URL, error)
	if o.proxy != "" {
		u, err := url.Parse(o.proxy)
		if err == nil {
			proxyFn = http.ProxyURL(u)
		}
	}

	for ini := 0; ini < o.n; ini += o.c {
		fim := min(ini+o.c, o.n)
		lote := fim - ini
		clientes := make([]*http.Client, lote)
		var wp sync.WaitGroup
		for j := 0; j < lote; j++ {
			wp.Add(1)
			go func(j int) {
				defer wp.Done()
				r := reqs[(ini+j)%len(reqs)]
				tr := &http.Transport{
					Proxy:               proxyFn,
					TLSClientConfig:     &tls.Config{InsecureSkipVerify: o.inseguro},
					ForceAttemptHTTP2:   !o.forcaH1,
					MaxIdleConnsPerHost: 1,
					DisableCompression:  true,
				}
				if proxyFn == nil {
					if c, err := conectar(r, o, alpnDe(o)); err == nil {
						usada := false
						var mu sync.Mutex
						tr.DialTLSContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
							mu.Lock()
							defer mu.Unlock()
							if !usada {
								usada = true
								return c, nil
							}
							return conectar(r, o, alpnDe(o))
						}
						tr.DialContext = tr.DialTLSContext
					}
				}
				clientes[j] = &http.Client{
					Transport: tr,
					Timeout:   o.timeout,
					CheckRedirect: func(*http.Request, []*http.Request) error {
						return http.ErrUseLastResponse
					},
				}
			}(j)
		}
		wp.Wait()

		pronto := make(chan struct{})
		var wg sync.WaitGroup
		for j := 0; j < lote; j++ {
			idx := ini + j
			wg.Add(1)
			go func(idx, j int) {
				defer wg.Done()
				r := reqs[idx%len(reqs)]
				fonte := idx % len(reqs)
				corpo := corpoDe(r, o, idx+1)
				alvo := r.Scheme + "://" + r.Host + subst(r.Path, idx+1)
				req, err := http.NewRequest(r.Method, alvo, bytes.NewReader(corpo))
				if err != nil {
					res[idx] = resultado{N: idx + 1, Fonte: fonte, Erro: err.Error()}
					return
				}
				for _, h := range r.Headers {
					req.Header.Set(h.K, subst(h.V, idx+1))
				}
				req.Host = r.Host
				if len(corpo) > 0 {
					req.ContentLength = int64(len(corpo))
				}
				<-pronto
				t0 := time.Now()
				resp, err := clientes[j].Do(req)
				if err != nil {
					res[idx] = resultado{N: idx + 1, Fonte: fonte, Erro: err.Error(), Total: time.Since(t0)}
					return
				}
				espera := time.Since(t0)
				b, _ := io.ReadAll(io.LimitReader(resp.Body, int64(o.maxBody)))
				n, _ := io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				res[idx] = resultado{
					N: idx + 1, Fonte: fonte, Status: resp.StatusCode, Len: len(b) + int(n),
					Corpo: b, Cabec: resp.Header, Espera: espera, Total: time.Since(t0),
				}
			}(idx, j)
		}
		time.Sleep(o.aquece)
		close(pronto)
		wg.Wait()
	}
	return res
}

func alpnDe(o *opcoes) []string {
	if o.forcaH1 {
		return []string{"http/1.1"}
	}
	return []string{"h2", "http/1.1"}
}

func rodarLastByte(reqs []*Req, o *opcoes) []resultado {
	res := make([]resultado, o.n)
	for ini := 0; ini < o.n; ini += o.c {
		fim := min(ini+o.c, o.n)
		rodarLoteLastByte(reqs, o, ini, fim, res)
	}
	return res
}

func rodarLoteLastByte(reqs []*Req, o *opcoes, ini, fim int, res []resultado) {
	lote := fim - ini
	conns := make([]net.Conn, lote)
	pedidos := make([][]byte, lote)

	var wp sync.WaitGroup
	for j := 0; j < lote; j++ {
		wp.Add(1)
		go func(j int) {
			defer wp.Done()
			idx := ini + j
			r := reqs[idx%len(reqs)]
			c, err := conectar(r, o, []string{"http/1.1"})
			if err != nil {
				res[idx] = resultado{N: idx + 1, Fonte: idx % len(reqs), Erro: "conexão: " + err.Error()}
				return
			}
			conns[j] = c
			pedidos[j] = montarHTTP1(r, o, idx+1)
		}(j)
	}
	wp.Wait()

	var wg sync.WaitGroup
	pronto := make(chan struct{})
	for j := 0; j < lote; j++ {
		if conns[j] == nil {
			continue
		}
		wg.Add(1)
		go func(j int) {
			defer wg.Done()
			idx := ini + j
			fonte := idx % len(reqs)
			c := conns[j]
			defer c.Close()
			p := pedidos[j]
			c.SetWriteDeadline(time.Now().Add(o.timeout))
			if _, err := c.Write(p[:len(p)-1]); err != nil {
				res[idx] = resultado{N: idx + 1, Fonte: fonte, Erro: "escrita: " + err.Error()}
				return
			}
			c.SetDeadline(time.Time{})
			<-pronto
			t0 := time.Now()
			c.SetWriteDeadline(time.Now().Add(o.timeout))
			if _, err := c.Write(p[len(p)-1:]); err != nil {
				res[idx] = resultado{N: idx + 1, Fonte: fonte, Erro: "último byte: " + err.Error()}
				return
			}
			enviado := time.Since(t0)
			c.SetReadDeadline(time.Now().Add(o.timeout))
			br := bufio.NewReader(c)
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				res[idx] = resultado{N: idx + 1, Fonte: fonte, Erro: "resposta: " + err.Error(), Total: time.Since(t0)}
				return
			}
			espera := time.Since(t0)
			b, _ := io.ReadAll(io.LimitReader(resp.Body, int64(o.maxBody)))
			n, _ := io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			res[idx] = resultado{
				N: idx + 1, Fonte: fonte, Status: resp.StatusCode, Len: len(b) + int(n), Corpo: b,
				Cabec: resp.Header, Espera: espera, Total: time.Since(t0), Enviado: enviado,
			}
		}(j)
	}
	time.Sleep(o.aquece)
	close(pronto)
	wg.Wait()
}

func montarHTTP1(r *Req, o *opcoes, n int) []byte {
	corpo := corpoDe(r, o, n)
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", r.Method, subst(r.Path, n))
	fmt.Fprintf(&b, "Host: %s\r\n", r.Host)
	for _, h := range r.Headers {
		fmt.Fprintf(&b, "%s: %s\r\n", h.K, subst(h.V, n))
	}
	if len(corpo) > 0 || r.Method == "POST" || r.Method == "PUT" || r.Method == "PATCH" {
		fmt.Fprintf(&b, "Content-Length: %s\r\n", strconv.Itoa(len(corpo)))
	}
	b.WriteString("Connection: close\r\n\r\n")
	b.Write(corpo)
	return b.Bytes()
}
