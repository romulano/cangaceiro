package main

import (
	"bufio"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const version = "1.0"

const toolName = "hashcrack"

type ev map[string]any

var (
	jsonOut     bool
	jsonMu      sync.Mutex
	jsonW       *bufio.Writer
	jsonEnc     *json.Encoder
	jsonN       int
	jsonStarted bool
	jsonStart   time.Time
)

func jsonBegin(argv []string) {
	if !jsonOut {
		return
	}
	jsonW = bufio.NewWriter(os.Stdout)
	jsonEnc = json.NewEncoder(jsonW)
	jsonStart = time.Now()
	jsonStarted = true
	emit("begin", ev{"v": 1, "argv": argv, "start": jsonStart.UTC().Format(time.RFC3339)})
}

func emit(kind string, fields ev) {
	if !jsonOut || jsonEnc == nil {
		return
	}
	fields["kind"] = kind
	fields["tool"] = toolName
	jsonMu.Lock()
	defer jsonMu.Unlock()
	if kind != "begin" && kind != "end" && kind != "log" {
		jsonN++
	}
	jsonEnc.Encode(fields)
	jsonW.Flush()
}

func jsonEnd(ok bool, errMsg string) {
	if !jsonOut || !jsonStarted {
		return
	}
	jsonStarted = false
	jsonMu.Lock()
	n := jsonN
	jsonMu.Unlock()
	f := ev{"ok": ok, "count": n, "dur_ms": time.Since(jsonStart).Milliseconds()}
	if errMsg != "" {
		f["err"] = errMsg
	}
	emit("end", f)
}

type hashType int

const (
	htUnknown hashType = iota
	htMD5
	htSHA1
	htSHA224
	htSHA256
	htSHA384
	htSHA512
	htNTLM
	htUnixCrypt
)

var htName = map[hashType]string{
	htMD5: "md5", htSHA1: "sha1", htSHA224: "sha224", htSHA256: "sha256",
	htSHA384: "sha384", htSHA512: "sha512", htNTLM: "ntlm", htUnixCrypt: "unix-crypt",
}

type target struct {
	raw     string
	label   string
	user    string
	digest  string
	typ     hashType
	cracked atomic.Bool
	result  string
}

type options struct {
	wordlist string
	single   string
	hashFile string
	format   string
	rules    bool
	workers  int
	outFile  string
	quiet    bool
	stdinWL  bool
	jsonOut  bool
}

func usage() {
	fmt.Fprintf(os.Stderr, `hashcrack %s — quebrador de hash por dicionário, paralelo (substituto de john/hashcat)

USO
  hashcrack -w <wordlist> (-hash <hash> | -hf <arquivo>) [opções]

ENTRADA
  -hash <h>        um hash (ou "usuario:hash")
  -hf <arquivo>    arquivo com um hash por linha (aceita "usuario:hash")
  -w <wordlist>    dicionário de senhas (obrigatório); "-" lê da entrada padrão

FORMATO
  -f <formato>     força o tipo: md5 sha1 sha224 sha256 sha384 sha512 ntlm auto
                   (padrão: auto — detecta por prefixo/comprimento)
  -rules           aplica mangling (capitalize/upper + sufixos comuns), como o ntcrack.py

DESEMPENHO
  -t <n>           workers                                       (padrão: nº de CPUs)
  -q               silencioso (só as senhas achadas)
  -o <arquivo>     grava "hash:senha" dos que quebrarem
  -json            stdout vira NDJSON (um evento por linha, streaming);
                   progresso e avisos continuam no stderr; -q não afeta o NDJSON

FORMATOS SUPORTADOS
  raw:   md5, sha1, sha224, sha256, sha384, sha512  (hex)
  ntlm:  MD4 do UTF-16LE (etype 23 / rc4-hmac / NT hash)
  crypt: $1$ (md5crypt), $5$ (sha256crypt), $6$ (sha512crypt)
  NÃO suportados (use john/hashcat): bcrypt $2*$, yescrypt $y$, argon2

EXEMPLOS
  # NT hash do svc_scada, como na ctf-08 (auto-detecta ntlm por ser hex de 32)
  hashcrack -f ntlm -hash <nthash> -w seclists/Passwords/Leaked-Databases/rockyou.txt -rules

  # /etc/shadow inteiro (formato usuario:hash), auto-detecção por linha
  hashcrack -hf shadow.txt -w seclists/Passwords/Leaked-Databases/rockyou.txt

  # md5 avulso
  hashcrack -hash 5f4dcc3b5aa765d61d8327deb882cf99 -w rockyou.txt

  # sha256crypt com wordlist pela entrada padrão
  cat rockyou.txt | hashcrack -hf hashes.txt -w -

  # NDJSON para pipeline/motor (begin, um "cracked" por acerto, end)
  hashcrack -hf shadow.txt -w rockyou.txt -json | jq -c .
`, version)
}

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "hashcrack: "+format+"\n", a...)
	fmt.Fprintln(os.Stderr, `tente "hashcrack -h"`)
	jsonEnd(false, fmt.Sprintf(format, a...))
	os.Exit(2)
}

func parseArgs(argv []string) *options {
	o := &options{format: "auto", workers: runtime.NumCPU()}
	next := func(i *int, name string) string {
		if *i+1 >= len(argv) {
			die("a opção %s exige um valor", name)
		}
		*i++
		return argv[*i]
	}
	for i := 0; i < len(argv); i++ {
		switch a := argv[i]; a {
		case "-h", "--help":
			usage()
			os.Exit(0)
		case "-w":
			o.wordlist = next(&i, a)
		case "-hash", "-hash1", "--hash":
			o.single = next(&i, a)
		case "-hf", "--hash-file":
			o.hashFile = next(&i, a)
		case "-f", "--format":
			o.format = strings.ToLower(next(&i, a))
		case "-rules":
			o.rules = true
		case "-t":
			o.workers = atoiOr(next(&i, a), o.workers)
		case "-o":
			o.outFile = next(&i, a)
		case "-q":
			o.quiet = true
		case "-json", "--json":
			o.jsonOut = true
		default:
			die("opção desconhecida: %s", a)
		}
	}
	if o.wordlist == "" {
		usage()
		fmt.Fprintln(os.Stderr, "\nhashcrack: falta -w")
		os.Exit(2)
	}
	if o.single == "" && o.hashFile == "" {
		usage()
		fmt.Fprintln(os.Stderr, "\nhashcrack: informe -hash ou -hf")
		os.Exit(2)
	}
	if o.workers < 1 {
		o.workers = 1
	}
	return o
}

func atoiOr(s string, def int) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return def
		}
		n = n*10 + int(c-'0')
	}
	if s == "" {
		return def
	}
	return n
}

func detectType(h, forced string) hashType {
	switch forced {
	case "md5":
		return htMD5
	case "sha1":
		return htSHA1
	case "sha224":
		return htSHA224
	case "sha256":
		return htSHA256
	case "sha384":
		return htSHA384
	case "sha512":
		return htSHA512
	case "ntlm", "nt":
		return htNTLM
	}
	if strings.HasPrefix(h, "$1$") || strings.HasPrefix(h, "$5$") || strings.HasPrefix(h, "$6$") {
		return htUnixCrypt
	}
	if isHex(h) {
		switch len(h) {
		case 32:
			return htMD5
		case 40:
			return htSHA1
		case 56:
			return htSHA224
		case 64:
			return htSHA256
		case 96:
			return htSHA384
		case 128:
			return htSHA512
		}
	}
	return htUnknown
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func loadTargets(o *options) []*target {
	var lines []string
	if o.single != "" {
		lines = append(lines, o.single)
	}
	if o.hashFile != "" {
		data, err := os.ReadFile(o.hashFile)
		if err != nil {
			die("-hf: %v", err)
		}
		for _, l := range strings.Split(string(data), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				lines = append(lines, l)
			}
		}
	}
	var out []*target
	for _, l := range lines {
		label, digest := l, l
		user := ""
		if i := strings.Index(l, ":"); i > 0 && !strings.HasPrefix(l, "$") {
			label = l[:i]
			user = label
			digest = l[i+1:]
			if strings.HasPrefix(digest, "$") {
				if j := strings.Index(digest, ":"); j > 0 {
					digest = digest[:j]
				}
			}
		}
		t := &target{raw: l, label: label, user: user, digest: strings.TrimSpace(digest)}
		t.typ = detectType(t.digest, o.format)
		if t.typ == htUnixCrypt && !strings.HasPrefix(t.digest, "$1$") &&
			!strings.HasPrefix(t.digest, "$5$") && !strings.HasPrefix(t.digest, "$6$") {
		}
		if t.typ != htNTLM && t.typ != htUnixCrypt {
			t.digest = strings.ToLower(t.digest)
		}
		out = append(out, t)
	}
	return out
}

func rawDigest(typ hashType, pw string) string {
	switch typ {
	case htMD5:
		s := md5.Sum([]byte(pw))
		return hex.EncodeToString(s[:])
	case htSHA1:
		s := sha1.Sum([]byte(pw))
		return hex.EncodeToString(s[:])
	case htSHA224:
		s := sha256.Sum224([]byte(pw))
		return hex.EncodeToString(s[:])
	case htSHA256:
		s := sha256.Sum256([]byte(pw))
		return hex.EncodeToString(s[:])
	case htSHA384:
		s := sha512.Sum384([]byte(pw))
		return hex.EncodeToString(s[:])
	case htSHA512:
		s := sha512.Sum512([]byte(pw))
		return hex.EncodeToString(s[:])
	case htNTLM:
		s := ntlmBytes(pw)
		return hex.EncodeToString(s[:])
	}
	return ""
}

func matches(t *target, pw string) bool {
	if t.typ == htUnixCrypt {
		ok, _ := verifyUnixCrypt(pw, t.digest)
		return ok
	}
	return rawDigest(t.typ, pw) == t.digest
}

func mangle(pw string, out *[]string) {
	*out = (*out)[:0]
	*out = append(*out, pw)
	cap := capitalize(pw)
	*out = append(*out, cap, strings.ToUpper(pw))
	for _, suf := range []string{"1", "123", "!", "2026", "2025", "01", "#1", "1!", "123!", "@123"} {
		*out = append(*out, pw+suf, cap+suf)
	}
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func main() {
	o := parseArgs(os.Args[1:])
	jsonOut = o.jsonOut
	jsonBegin(os.Args[1:])
	targets := loadTargets(o)

	var supported []*target
	for _, t := range targets {
		if strings.HasPrefix(t.digest, "$2") || strings.HasPrefix(t.digest, "$y$") ||
			strings.HasPrefix(t.digest, "$7$") || strings.HasPrefix(t.digest, "$argon2") {
			fmt.Fprintf(os.Stderr, "[!] %s: bcrypt/yescrypt/argon2 não suportados sem dependência — use john/hashcat\n", short(t.digest))
			continue
		}
		if t.typ == htUnknown {
			fmt.Fprintf(os.Stderr, "[!] %s: tipo não reconhecido (use -f); pulando\n", short(t.digest))
			continue
		}
		supported = append(supported, t)
	}
	if len(supported) == 0 {
		die("nenhum hash suportado para quebrar")
	}
	fmt.Fprintf(os.Stderr, "[*] %d hash(es), %d worker(s), formato(s): %s\n",
		len(supported), o.workers, typeSummary(supported))

	hasCrypt := false
	for _, t := range supported {
		if t.typ == htUnixCrypt {
			hasCrypt = true
		}
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	wl, closeWL := openWordlist(o.wordlist)
	defer closeWL()

	start := time.Now()
	var tried int64
	var remaining atomic.Int64
	remaining.Store(int64(len(supported)))
	var allDone atomic.Bool

	lines := make(chan []string, o.workers*2)
	var wg sync.WaitGroup
	for i := 0; i < o.workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var buf []string
			for batch := range lines {
				if ctx.Err() != nil {
					return
				}
				for _, pw := range batch {
					atomic.AddInt64(&tried, 1)
					cands := []string{pw}
					if o.rules {
						mangle(pw, &buf)
						cands = buf
					}
					for _, cand := range cands {
						for _, t := range supported {
							if t.cracked.Load() {
								continue
							}
							if matches(t, cand) {
								if t.cracked.CompareAndSwap(false, true) {
									t.result = cand
									report(o, t)
									if remaining.Add(-1) == 0 {
										allDone.Store(true)
										cancel()
										return
									}
								}
							}
						}
					}
				}
			}
		}()
	}

	go func() {
		defer close(lines)
		const batchSize = 2048
		batch := make([]string, 0, batchSize)
		sc := bufio.NewScanner(wl)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			if ctx.Err() != nil {
				return
			}
			batch = append(batch, strings.TrimRight(sc.Text(), "\r\n"))
			if len(batch) >= batchSize {
				select {
				case lines <- batch:
				case <-ctx.Done():
					return
				}
				batch = make([]string, 0, batchSize)
			}
		}
		if len(batch) > 0 {
			lines <- batch
		}
	}()

	stop := make(chan struct{})
	if !o.quiet {
		go func() {
			interval := 5 * time.Second
			if hasCrypt {
				interval = 2 * time.Second
			}
			t := time.NewTicker(interval)
			defer t.Stop()
			for {
				select {
				case <-t.C:
					n := atomic.LoadInt64(&tried)
					fmt.Fprintf(os.Stderr, "[*] %d tentativas (%.0f/s), %d hash(es) restante(s)\n",
						n, float64(n)/time.Since(start).Seconds(), remaining.Load())
				case <-stop:
					return
				}
			}
		}()
	}

	wg.Wait()
	close(stop)

	cracked := 0
	for _, t := range supported {
		if t.cracked.Load() {
			cracked++
		}
	}
	fmt.Fprintf(os.Stderr, "[*] %d/%d quebrado(s) em %.1fs (%d tentativas)\n",
		cracked, len(supported), time.Since(start).Seconds(), atomic.LoadInt64(&tried))
	writeResults(o, supported)
	if ctx.Err() != nil && !allDone.Load() {
		jsonEnd(false, "interrompido antes de esgotar a wordlist")
	} else {
		jsonEnd(true, "")
	}
	if cracked == 0 {
		os.Exit(1)
	}
}

func report(o *options, t *target) {
	f := ev{"value": t.digest, "plain": t.result}
	if n := htName[t.typ]; n != "" {
		f["type"] = n
	}
	if t.user != "" {
		f["user"] = t.user
	}
	emit("cracked", f)
	if jsonOut {
		return
	}
	if o.quiet {
		fmt.Println(t.result)
		return
	}
	fmt.Printf("[+] %s (%s): %s\n", t.label, htName[t.typ], t.result)
}

func writeResults(o *options, ts []*target) {
	if o.outFile == "" {
		return
	}
	var sb strings.Builder
	for _, t := range ts {
		if t.cracked.Load() {
			fmt.Fprintf(&sb, "%s:%s\n", t.digest, t.result)
		}
	}
	if err := os.WriteFile(o.outFile, []byte(sb.String()), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "[!] -o: %v\n", err)
	}
}

func openWordlist(path string) (*os.File, func()) {
	if path == "-" {
		return os.Stdin, func() {}
	}
	f, err := os.Open(path)
	if err != nil {
		die("wordlist: %v", err)
	}
	return f, func() { f.Close() }
}

func short(s string) string {
	if len(s) > 24 {
		return s[:24] + "…"
	}
	return s
}

func typeSummary(ts []*target) string {
	seen := map[string]bool{}
	var names []string
	for _, t := range ts {
		n := htName[t.typ]
		if !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	return strings.Join(names, ", ")
}
