package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const version = "1.0"

type hit struct {
	Seq       int64             `json:"seq"`
	Time      string            `json:"time"`
	Remote    string            `json:"remote"`
	Method    string            `json:"method"`
	Path      string            `json:"path"`
	Query     string            `json:"query,omitempty"`
	Proto     string            `json:"proto"`
	Host      string            `json:"host"`
	UserAgent string            `json:"user_agent,omitempty"`
	Headers   map[string]string `json:"headers"`
	Body      string            `json:"body,omitempty"`
	BodyLen   int               `json:"body_len"`
}

var (
	port     = flag.Int("p", 8000, "porta de escuta")
	bind     = flag.String("b", "0.0.0.0", "endereço de bind")
	logdir   = flag.String("l", "./oob-logs", "diretório onde cada hit vira um arquivo")
	serveDir = flag.String("d", "", "serve arquivos deste diretório (payloads); vazio = só responde 200")
	respBody = flag.String("r", "ok\n", "corpo devolvido quando não há arquivo correspondente")
	respCT   = flag.String("ct", "", "Content-Type das respostas sintéticas (ex.: application/json)")
	respCode = flag.Int("code", 200, "status devolvido nas respostas sintéticas")
	asJSON   = flag.Bool("json", false, "stdout em NDJSON (um evento por hit)")
	quiet    = flag.Bool("q", false, "só a linha de resumo por hit, sem headers/corpo")
	maxBody  = flag.Int64("maxbody", 1<<20, "bytes de corpo lidos por requisição")
	only     = flag.String("only", "", "só registra hits cujo caminho contém esta substring")
	respHdrs headerList
)

type headerList []string

func (h *headerList) String() string { return strings.Join(*h, ", ") }
func (h *headerList) Set(v string) error {
	if !strings.Contains(v, ":") {
		return fmt.Errorf("header precisa do formato \"Nome: valor\"")
	}
	*h = append(*h, v)
	return nil
}

func usage() {
	w := flag.CommandLine.Output()
	fmt.Fprintf(w, `oobcatch %s — catcher de interações out-of-band via HTTP

Sobe um servidor HTTP que aceita QUALQUER método e caminho, responde na hora
e registra a requisição inteira (origem, método, caminho, headers, corpo).
Serve para provar interação cega: SSRF, prompt injection num agente, XSS com
exfiltração, webhook que ninguém sabe se dispara.

USO
  oobcatch [opções]

OPÇÕES
`, version)
	flag.PrintDefaults()
	fmt.Fprintf(w, `
SAÍDA
  stdout: uma linha por hit (greppável) ou NDJSON com -json.
  %s/NNNN-<metodo>-<caminho>.txt: a requisição crua, uma por arquivo.
  Erros e o banner de início vão para stderr.

EXEMPLOS
  # escuta na tun0, porta 8000, e mostra tudo que chegar
  oobcatch -p 8000 -l ctf-12/logs/oob

  # serve um payload (ex.: /x.js) e registra quem o buscou
  oobcatch -p 80 -d ./payloads -l ctf-12/logs/oob

  # só interessa o token único que eu plantei no feedback
  oobcatch -p 8000 -only /tk-9f2a -json | tee ctf-12/logs/oob.ndjson
`, *logdir)
}

func main() {
	flag.Var(&respHdrs, "rh", "header extra na resposta, repetível (ex.: -rh \"Location: http://alvo/\")")
	flag.Usage = usage
	flag.Parse()
	if *port <= 0 || *port > 65535 {
		fmt.Fprintln(os.Stderr, "erro: porta inválida")
		usage()
		os.Exit(2)
	}
	if err := os.MkdirAll(*logdir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "erro: não consegui criar %s: %v\n", *logdir, err)
		os.Exit(1)
	}

	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	var mu sync.Mutex
	var seq int64

	var fileSrv http.Handler
	if *serveDir != "" {
		fileSrv = http.FileServer(http.Dir(*serveDir))
	}

	h := func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, *maxBody))
		r.Body.Close()

		if *only != "" && !strings.Contains(r.URL.Path, *only) {
			writeResp(w, r, fileSrv, body)
			return
		}

		n := atomic.AddInt64(&seq, 1)
		hdr := make(map[string]string, len(r.Header))
		for k, v := range r.Header {
			hdr[k] = strings.Join(v, ", ")
		}
		hit := hit{
			Seq: n, Time: time.Now().Format(time.RFC3339Nano),
			Remote: r.RemoteAddr, Method: r.Method, Path: r.URL.Path,
			Query: r.URL.RawQuery, Proto: r.Proto, Host: r.Host,
			UserAgent: r.UserAgent(), Headers: hdr,
			Body: string(body), BodyLen: len(body),
		}

		mu.Lock()
		if *asJSON {
			b, _ := json.Marshal(hit)
			out.Write(b)
			out.WriteByte('\n')
		} else {
			fmt.Fprintf(out, "[%s] #%d %s %s%s  from=%s ua=%q body=%dB\n",
				hit.Time[11:19], n, hit.Method, hit.Path, qs(hit.Query),
				hostOnly(hit.Remote), hit.UserAgent, hit.BodyLen)
			if !*quiet {
				for k, v := range hdr {
					fmt.Fprintf(out, "    %s: %s\n", k, v)
				}
				if len(body) > 0 {
					fmt.Fprintf(out, "    --- body ---\n    %s\n",
						strings.ReplaceAll(string(body), "\n", "\n    "))
				}
			}
		}
		out.Flush()
		mu.Unlock()

		fn := filepath.Join(*logdir, fmt.Sprintf("%04d-%s-%s.txt", n, r.Method, safe(r.URL.Path)))
		if f, err := os.Create(fn); err == nil {
			fmt.Fprintf(f, "%s %s %s\nHost: %s\nRemote: %s\nTime: %s\n\n",
				r.Method, r.URL.RequestURI(), r.Proto, r.Host, r.RemoteAddr, hit.Time)
			for k, v := range hdr {
				fmt.Fprintf(f, "%s: %s\n", k, v)
			}
			f.WriteString("\n")
			f.Write(body)
			f.Close()
		}

		writeResp(w, r, fileSrv, body)
	}

	srv := &http.Server{
		Addr:              fmt.Sprintf("%s:%d", *bind, *port),
		Handler:           http.HandlerFunc(h),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "erro: não consegui escutar em %s: %v\n", srv.Addr, err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "oobcatch %s escutando em http://%s/  (logs em %s)\n", version, srv.Addr, *logdir)

	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		srv.Shutdown(c)
	}()

	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "erro: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "\noobcatch: %d hit(s) registrados em %s\n", atomic.LoadInt64(&seq), *logdir)
}

func writeResp(w http.ResponseWriter, r *http.Request, fileSrv http.Handler, body []byte) {
	if fileSrv != nil && r.Method == http.MethodGet {
		if p := filepath.Join(*serveDir, filepath.Clean(r.URL.Path)); fileExists(p) {
			fileSrv.ServeHTTP(w, r)
			return
		}
	}
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Headers", "*")
	w.Header().Set("Access-Control-Allow-Methods", "*")
	if *respCT != "" {
		w.Header().Set("Content-Type", *respCT)
	}
	for _, h := range respHdrs {
		if k, v, ok := strings.Cut(h, ":"); ok {
			w.Header().Set(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
	w.WriteHeader(*respCode)
	io.WriteString(w, *respBody)
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func qs(q string) string {
	if q == "" {
		return ""
	}
	return "?" + q
}

func hostOnly(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

func safe(p string) string {
	p = strings.Trim(p, "/")
	if p == "" {
		p = "root"
	}
	var b strings.Builder
	for _, r := range p {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	s := b.String()
	if len(s) > 60 {
		s = s[:60]
	}
	return s
}
