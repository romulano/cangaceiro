// exfilcatcher: servidor HTTP que captura requisicoes (ex.: exfiltracao via XSS)
// e as grava em arquivo. Uso autorizado apenas.
package main

import (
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
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var (
	flagAddr     = flag.String("addr", "127.0.0.1", "endereco/IP onde escutar")
	flagPort     = flag.Int("port", 9877, "porta TCP onde escutar")
	flagOut      = flag.String("out", "exfil_capture.txt", "arquivo de saida (modo append)")
	flagDuration = flag.Duration("duration", 60*time.Second, "tempo ate encerrar (0 = indefinido)")
	flagMaxBody  = flag.Int64("max-body", 1<<20, "maximo de bytes do corpo gravado por requisicao")
	flagJSON     = flag.Bool("json", false, "saida NDJSON (um objeto JSON por linha)")
)

var (
	stdoutMu sync.Mutex
	fileMu   sync.Mutex
	count    atomic.Int64
	outFile  *os.File
)

func emit(obj map[string]any, human string) {
	stdoutMu.Lock()
	defer stdoutMu.Unlock()
	if *flagJSON {
		b, _ := json.Marshal(obj)
		fmt.Println(string(b))
	} else {
		fmt.Println(human)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `exfilcatcher - captura requisicoes HTTP (GET/POST/OPTIONS...) e grava em arquivo.

Uso:
  exfilcatcher [flags]

Flags:
  -addr string      endereco/IP onde escutar (padrao "127.0.0.1")
  -port int         porta TCP (padrao 9877)
  -out string       arquivo de saida, modo append (padrao "exfil_capture.txt")
  -duration dur     tempo ate encerrar, ex.: 60s, 5m; 0 = indefinido (padrao 60s)
  -max-body int     maximo de bytes do corpo gravado por requisicao (padrao 1048576)
  -json             saida NDJSON (eventos: start, request, stop, error)
  -h, --help        esta ajuda

Exemplo:
  exfilcatcher -addr 172.17.0.1 -port 9877 -out /tmp/exfil_capture.txt -duration 60s

Cada requisicao e gravada no arquivo como:
  METHOD: <metodo>
  PATH: <path?querystring>
  BODY:
  <corpo>
  ---
`)
}

func die(msg string, code int) {
	emit(map[string]any{"event": "error", "error": msg}, "erro: "+msg)
	os.Exit(code)
}

func handler(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Headers", "*")
	h.Set("Access-Control-Allow-Methods", "*")
	h.Set("Cache-Control", "no-store")

	body, _ := io.ReadAll(io.LimitReader(r.Body, *flagMaxBody+1))
	truncated := false
	if int64(len(body)) > *flagMaxBody {
		body = body[:*flagMaxBody]
		truncated = true
	}
	path := r.URL.RequestURI()

	rec := fmt.Sprintf("METHOD: %s\nPATH: %s\nBODY:\n%s\n---\n", r.Method, path, body)
	fileMu.Lock()
	_, err := outFile.WriteString(rec)
	fileMu.Unlock()
	if err != nil {
		emit(map[string]any{"event": "error", "error": "gravacao: " + err.Error()}, "erro de gravacao: "+err.Error())
	}

	n := count.Add(1)
	emit(map[string]any{
		"event":     "request",
		"n":         n,
		"time":      time.Now().UTC().Format(time.RFC3339Nano),
		"remote":    r.RemoteAddr,
		"method":    r.Method,
		"path":      path,
		"body_len":  len(body),
		"body":      string(body),
		"truncated": truncated,
	}, fmt.Sprintf("[%s] #%d %s %s %s (%d bytes)", time.Now().Format("15:04:05"), n, r.RemoteAddr, r.Method, path, len(body)))

	w.WriteHeader(http.StatusOK)
}

func main() {
	flag.Usage = usage
	flag.Parse()

	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "argumentos inesperados: %v\n\n", flag.Args())
		usage()
		os.Exit(2)
	}
	if *flagPort < 1 || *flagPort > 65535 {
		fmt.Fprintln(os.Stderr, "porta invalida (1-65535)")
		os.Exit(2)
	}
	if *flagDuration < 0 {
		fmt.Fprintln(os.Stderr, "duration nao pode ser negativa")
		os.Exit(2)
	}
	if *flagMaxBody < 0 || *flagOut == "" {
		fmt.Fprintln(os.Stderr, "max-body/out invalido")
		os.Exit(2)
	}

	if dir := filepath.Dir(*flagOut); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			die("criando diretorio: "+err.Error(), 1)
		}
	}
	f, err := os.OpenFile(*flagOut, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		die("abrindo arquivo de saida: "+err.Error(), 1)
	}
	outFile = f
	defer f.Close()

	addr := net.JoinHostPort(*flagAddr, strconv.Itoa(*flagPort))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		die("listen: "+err.Error(), 1)
	}

	srv := &http.Server{
		Handler:           http.HandlerFunc(handler),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	emit(map[string]any{
		"event": "start", "addr": addr, "out": *flagOut, "duration": flagDuration.String(),
	}, fmt.Sprintf("escutando em %s, gravando em %s (duration=%s)", addr, *flagOut, *flagDuration))

	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)

	var timer <-chan time.Time
	if *flagDuration > 0 {
		t := time.NewTimer(*flagDuration)
		defer t.Stop()
		timer = t.C
	}

	reason := ""
	code := 0
	select {
	case <-timer:
		reason = "duration"
	case s := <-sig:
		reason = "signal: " + s.String()
	case err := <-serveErr:
		reason = "erro: " + err.Error()
		code = 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	fileMu.Lock()
	_ = f.Sync()
	fileMu.Unlock()

	emit(map[string]any{"event": "stop", "reason": reason, "requests": count.Load()},
		fmt.Sprintf("encerrado (%s); %d requisicoes capturadas", reason, count.Load()))
	os.Exit(code)
}
