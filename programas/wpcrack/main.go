package main

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func wpPre(pw string) []byte {
	h := hmac.New(sha512.New384, []byte("wp-sha384"))
	h.Write([]byte(strings.TrimSpace(pw)))
	return []byte(base64.StdEncoding.EncodeToString(h.Sum(nil)))
}

func main() {
	hash := flag.String("hash", "", "hash WP ($wp$2y$...)")
	wl := flag.String("w", "", "wordlist")
	verify := flag.String("verify", "", "senha conhecida para validar algoritmo")
	c := flag.Int("c", 16, "workers")
	flag.BoolVar(&jsonOut, "json", false, "NDJSON em stdout (um \"cracked\" no acerto; ver ../EVENTOS.md)")
	flag.Parse()
	jsonBegin(os.Args[1:])
	if *hash == "" {
		jsonEnd(false, "faltou -hash")
		fmt.Fprintln(os.Stderr, "faltou -hash")
		os.Exit(2)
	}
	bh := strings.TrimPrefix(*hash, "$wp")
	if *verify != "" {
		err := bcrypt.CompareHashAndPassword([]byte(bh), wpPre(*verify))
		fmt.Printf("verify %q -> match=%v (err=%v)\n", *verify, err == nil, err)
		return
	}
	f, err := os.Open(*wl)
	if err != nil {
		jsonEnd(false, err.Error())
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer f.Close()
	words := make(chan string, 1024)
	var found int32
	var tried int64
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < *c; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for w := range words {
				if atomic.LoadInt32(&found) == 1 {
					return
				}
				atomic.AddInt64(&tried, 1)
				if bcrypt.CompareHashAndPassword([]byte(bh), wpPre(w)) == nil {
					if atomic.CompareAndSwapInt32(&found, 0, 1) {
						emit("cracked", ev{"value": *hash, "plain": w, "type": "wordpress"})
						if !jsonOut {
							fmt.Printf("\n[+] SENHA ENCONTRADA: %q\n", w)
						}
					}
					return
				}
			}
		}()
	}
	go func() {
		for atomic.LoadInt32(&found) == 0 {
			time.Sleep(3 * time.Second)
			t := atomic.LoadInt64(&tried)
			fmt.Fprintf(os.Stderr, "[*] %d tentadas, %.1f/s\n", t, float64(t)/time.Since(start).Seconds())
		}
	}()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		if atomic.LoadInt32(&found) == 1 {
			break
		}
		words <- sc.Text()
	}
	close(words)
	wg.Wait()
	if atomic.LoadInt32(&found) == 0 {
		msg := fmt.Sprintf("não encontrada (%d tentadas)", atomic.LoadInt64(&tried))
		emit("log", ev{"msg": msg, "lvl": "info"})
		if !jsonOut {
			fmt.Printf("\n[-] %s\n", msg)
		}
	}
	jsonEnd(true, "")
}
