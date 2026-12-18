package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

func usage() {
	fmt.Fprintf(os.Stderr, `tcprelay — relay TCP bidirecional para pivot

Uso:
  tcprelay -listen <ip:porta> -target <ip:porta> [-once] [-timeout d]

Flags:
  -listen   endereço local onde escutar           (padrão 127.0.0.1:9000)
  -target   endereço de destino a encaminhar        (obrigatório)
  -once     atende uma única conexão e sai           (padrão false)
  -timeout  timeout de conexão ao target             (padrão 10s)
  -q        silencia o log por conexão               (padrão false)

Exemplos:
  # No device Android (via adb shell), pivô para o backend interno:
  ./tcprelay -listen 0.0.0.0:9000 -target 172.20.0.10:31337
  # ...e no host:  adb forward tcp:9000 tcp:9000 ; depois fala com 127.0.0.1:9000

  # Uma conexão só, encerra após (bom para script one-shot):
  ./tcprelay -listen 127.0.0.1:5000 -target 10.0.0.5:6379 -once
`)
}

func main() {
	log.SetFlags(0)
	log.SetPrefix("")
	listen := flag.String("listen", "127.0.0.1:9000", "endereço local onde escutar")
	target := flag.String("target", "", "endereço de destino (obrigatório)")
	once := flag.Bool("once", false, "atende uma única conexão e sai")
	timeout := flag.Duration("timeout", 10*time.Second, "timeout de conexão ao target")
	quiet := flag.Bool("q", false, "silencia log por conexão")
	flag.Usage = usage
	flag.Parse()
	if *target == "" {
		usage()
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("[!] listen %s: %v", *listen, err)
	}
	defer ln.Close()
	if !*quiet {
		log.Printf("[*] tcprelay %s -> %s (once=%v)", *listen, *target, *once)
	}

	go func() { <-ctx.Done(); ln.Close() }()

	var wg sync.WaitGroup
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				wg.Wait()
				return
			default:
				log.Printf("[!] accept: %v", err)
				continue
			}
		}
		wg.Add(1)
		go func(client net.Conn) {
			defer wg.Done()
			handle(client, *target, *timeout, *quiet)
		}(c)
		if *once {
			wg.Wait()
			return
		}
	}
}

func handle(client net.Conn, target string, timeout time.Duration, quiet bool) {
	defer client.Close()
	d := net.Dialer{Timeout: timeout}
	up, err := d.Dial("tcp", target)
	if err != nil {
		if !quiet {
			log.Printf("[!] dial %s: %v", target, err)
		}
		return
	}
	defer up.Close()
	if !quiet {
		log.Printf("[+] %s <-> %s", client.RemoteAddr(), target)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); io.Copy(up, client); closeWrite(up) }()
	go func() { defer wg.Done(); io.Copy(client, up); closeWrite(client) }()
	wg.Wait()
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
}
