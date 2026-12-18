package proxy

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func fakeSocks5(t *testing.T, user, pass string) (addr string, authOK *int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var cnt int64
	authOK = &cnt
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSocks(c, user, pass, &cnt)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), authOK
}

func serveSocks(c net.Conn, user, pass string, cnt *int64) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	io.ReadFull(c, methods)
	needAuth := user != ""
	if needAuth {
		c.Write([]byte{0x05, 0x02})
		ah := make([]byte, 2)
		if _, err := io.ReadFull(c, ah); err != nil || ah[0] != 0x01 {
			return
		}
		u := make([]byte, int(ah[1]))
		io.ReadFull(c, u)
		pl := make([]byte, 1)
		io.ReadFull(c, pl)
		p := make([]byte, int(pl[0]))
		io.ReadFull(c, p)
		if string(u) != user || string(p) != pass {
			c.Write([]byte{0x01, 0x01})
			return
		}
		c.Write([]byte{0x01, 0x00})
	} else {
		c.Write([]byte{0x05, 0x00})
	}
	atomic.AddInt64(cnt, 1)
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[1] != 0x01 {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		b := make([]byte, 4)
		io.ReadFull(c, b)
		host = net.IP(b).String()
	case 0x03:
		l := make([]byte, 1)
		io.ReadFull(c, l)
		b := make([]byte, int(l[0]))
		io.ReadFull(c, b)
		host = string(b)
	default:
		return
	}
	pb := make([]byte, 2)
	io.ReadFull(c, pb)
	port := int(pb[0])<<8 | int(pb[1])
	target := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	up, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	c.SetDeadline(time.Time{})
	go io.Copy(up, c)
	io.Copy(c, up)
}

func TestProbeSocks5Auth(t *testing.T) {
	addr, _ := fakeSocks5(t, "alice", "s3nha")
	if err := Probe(mustURL(t, "socks5://alice:s3nha@"+addr), 3*time.Second); err != nil {
		t.Fatalf("probe com credencial correta deveria passar: %v", err)
	}
	if err := Probe(mustURL(t, "socks5://alice:errada@"+addr), 3*time.Second); err == nil {
		t.Fatal("probe com senha errada deveria falhar")
	}
	if err := Probe(mustURL(t, "socks5://"+addr), 3*time.Second); err == nil {
		t.Fatal("probe sem credencial num proxy que exige auth deveria falhar")
	}
}

func TestProbeRefused(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	if err := Probe(mustURL(t, "socks5://x:y@"+addr), 1*time.Second); err == nil {
		t.Fatal("probe para porta fechada deveria falhar (falhar fechado)")
	}
}

func TestSetUpstreamRoundtrip(t *testing.T) {
	p := New(nil, nil)
	if p.Upstream() != nil {
		t.Fatal("upstream inicial deveria ser nil (direto)")
	}
	u := mustURL(t, "socks5://a:b@127.0.0.1:1080")
	p.SetUpstream(u)
	if got := p.Upstream(); got == nil || got.Host != "127.0.0.1:1080" {
		t.Fatalf("upstream não persistiu: %v", got)
	}
	got, _ := p.proxyFunc(nil)
	if got == nil || got.Host != "127.0.0.1:1080" {
		t.Fatalf("proxyFunc não devolveu o upstream: %v", got)
	}
	p.SetUpstream(nil)
	if p.Upstream() != nil {
		t.Fatal("SetUpstream(nil) deveria limpar")
	}
}

func TestUpstreamChaining(t *testing.T) {
	target := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "olá do alvo")
	})}
	tln, _ := net.Listen("tcp", "127.0.0.1:0")
	go target.Serve(tln)
	defer target.Close()
	targetURL := "http://" + tln.Addr().String() + "/"

	socksAddr, authOK := fakeSocks5(t, "alice", "s3nha")

	p := New(nil, nil)
	p.SetUpstream(mustURL(t, "socks5://alice:s3nha@"+socksAddr))
	pln, _ := net.Listen("tcp", "127.0.0.1:0")
	psrv := &http.Server{Handler: p}
	go psrv.Serve(pln)
	defer psrv.Close()

	client := &http.Client{Transport: &http.Transport{
		Proxy: http.ProxyURL(mustURL(t, "http://"+pln.Addr().String())),
	}, Timeout: 5 * time.Second}

	resp, err := client.Get(targetURL)
	if err != nil {
		t.Fatalf("requisição encadeada falhou: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if strings.TrimSpace(string(b)) != "olá do alvo" {
		t.Fatalf("corpo inesperado: %q", b)
	}
	if atomic.LoadInt64(authOK) == 0 {
		t.Fatal("o tráfego NÃO passou pelo SOCKS5 autenticado (upstream ignorado)")
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
