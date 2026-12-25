package main

import (
	"bufio"
	"crypto/hmac"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
)

// ---- MD4 (RFC 1320) implementacao manual: stdlib nao possui ----

type md4ctx struct {
	s [4]uint32
}

func md4sum(data []byte) [16]byte {
	var c md4ctx
	c.s[0] = 0x67452301
	c.s[1] = 0xEFCDAB89
	c.s[2] = 0x98BADCFE
	c.s[3] = 0x10325476

	bitLen := uint64(len(data)) * 8
	// padding
	msg := make([]byte, len(data))
	copy(msg, data)
	msg = append(msg, 0x80)
	for len(msg)%64 != 56 {
		msg = append(msg, 0x00)
	}
	for i := 0; i < 8; i++ {
		msg = append(msg, byte(bitLen>>(8*uint(i))))
	}

	for off := 0; off < len(msg); off += 64 {
		c.block(msg[off : off+64])
	}

	var out [16]byte
	for i := 0; i < 4; i++ {
		out[i*4+0] = byte(c.s[i])
		out[i*4+1] = byte(c.s[i] >> 8)
		out[i*4+2] = byte(c.s[i] >> 16)
		out[i*4+3] = byte(c.s[i] >> 24)
	}
	return out
}

func rol(x uint32, n uint) uint32 { return (x << n) | (x >> (32 - n)) }

func (c *md4ctx) block(p []byte) {
	var x [16]uint32
	for i := 0; i < 16; i++ {
		x[i] = uint32(p[i*4]) | uint32(p[i*4+1])<<8 | uint32(p[i*4+2])<<16 | uint32(p[i*4+3])<<24
	}
	a, b, cc, d := c.s[0], c.s[1], c.s[2], c.s[3]

	f := func(x, y, z uint32) uint32 { return (x & y) | (^x & z) }
	g := func(x, y, z uint32) uint32 { return (x & y) | (x & z) | (y & z) }
	h := func(x, y, z uint32) uint32 { return x ^ y ^ z }

	// round 1
	r1 := []uint{3, 7, 11, 19}
	for i := 0; i < 16; i++ {
		s := r1[i%4]
		a = rol(a+f(b, cc, d)+x[i], s)
		a, b, cc, d = d, a, b, cc
	}
	// round 2
	r2 := []uint{3, 5, 9, 13}
	idx2 := []int{0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15}
	for i := 0; i < 16; i++ {
		s := r2[i%4]
		a = rol(a+g(b, cc, d)+x[idx2[i]]+0x5A827999, s)
		a, b, cc, d = d, a, b, cc
	}
	// round 3
	r3 := []uint{3, 9, 11, 15}
	idx3 := []int{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15}
	for i := 0; i < 16; i++ {
		s := r3[i%4]
		a = rol(a+h(b, cc, d)+x[idx3[i]]+0x6ED9EBA1, s)
		a, b, cc, d = d, a, b, cc
	}

	c.s[0] += a
	c.s[1] += b
	c.s[2] += cc
	c.s[3] += d
}

// ---- NTLM = MD4(UTF-16LE(password)) ----

func utf16le(s string) []byte {
	r := []rune(s)
	out := make([]byte, 0, len(r)*2)
	for _, c := range r {
		if c > 0xFFFF {
			c = 0xFFFD // simplificacao: substitui fora do BMP
		}
		out = append(out, byte(c), byte(c>>8))
	}
	return out
}

func ntlmHash(pass string) [16]byte {
	return md4sum(utf16le(pass))
}

// ---- Rules ----

func applyRules(base string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	add(base)
	lower := strings.ToLower(base)
	upper := strings.ToUpper(base)
	var cap string
	if len(base) > 0 {
		r := []rune(lower)
		r[0] = []rune(strings.ToUpper(string(r[0])))[0]
		cap = string(r)
	}
	variants := []string{base, lower, upper, cap}
	suffixes := []string{"", "123", "!", "2023", "2024", "2025", "01"}
	for _, v := range variants {
		if v == "" {
			continue
		}
		for _, sfx := range suffixes {
			add(v + sfx)
		}
	}
	return out
}

// ---- hash parsing ----

type target struct {
	digest []byte // esperado (md5 hex decodificado)
	packet []byte // bytes do pacote NTP
}

func parseHash(s string) (*target, error) {
	const pfx = "$sntp-ms$"
	if !strings.HasPrefix(s, pfx) {
		return nil, fmt.Errorf("formato invalido: esperado %s<hexmd5>$<hexpacket>", pfx)
	}
	rest := s[len(pfx):]
	parts := strings.SplitN(rest, "$", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("formato invalido: faltando separador $ entre md5 e pacote")
	}
	dg, err := hex.DecodeString(strings.TrimSpace(parts[0]))
	if err != nil {
		return nil, fmt.Errorf("hexmd5 invalido: %v", err)
	}
	if len(dg) != 16 {
		return nil, fmt.Errorf("hexmd5 deve ter 16 bytes (32 hex), tem %d", len(dg))
	}
	pk, err := hex.DecodeString(strings.TrimSpace(parts[1]))
	if err != nil {
		return nil, fmt.Errorf("hexpacket invalido: %v", err)
	}
	return &target{digest: dg, packet: pk}, nil
}

// Verifica um candidato: HMAC-MD5(key=NTLM, msg=packet) == digest
func check(t *target, pass string) bool {
	key := ntlmHash(pass)
	m := hmac.New(md5.New, key[:])
	m.Write(t.packet)
	sum := m.Sum(nil)
	return hmac.Equal(sum, t.digest)
}

// ---- JSON eventos ----

type event struct {
	Event    string `json:"event"`
	Password string `json:"password,omitempty"`
	Tried    uint64 `json:"tried,omitempty"`
	Message  string `json:"message,omitempty"`
}

func main() {
	var (
		hashStr = flag.String("hash", "", "hash MS-SNTP no formato $sntp-ms$<hexmd5>$<hexpacket>")
		wordl   = flag.String("w", "", "arquivo de wordlist (uma senha por linha)")
		rules   = flag.Bool("rules", false, "aplica variacoes: capitalize/upper/lower + sufixos (123,!,2023,2024,2025,01)")
		threads = flag.Int("t", runtime.NumCPU(), "numero de workers concorrentes")
		quiet   = flag.Bool("q", false, "silencioso: imprime apenas o achado final")
		asJSON  = flag.Bool("json", false, "saida NDJSON (um objeto JSON por linha)")
	)

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "sntpcrack - quebra hash MS-SNTP (timeroast, modo hashcat 31300) por dicionario\n\n")
		fmt.Fprintf(os.Stderr, "Uso:\n  sntpcrack -hash '$sntp-ms$<hexmd5>$<hexpacket>' -w <wordlist> [-rules] [-t n] [-q] [-json]\n\n")
		fmt.Fprintf(os.Stderr, "Flags:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExemplo:\n  sntpcrack -hash '$sntp-ms$aabb...$ddee...' -w rockyou.txt -rules -t 8 -json\n")
	}

	flag.Parse()

	if *hashStr == "" || *wordl == "" {
		fmt.Fprintln(os.Stderr, "erro: -hash e -w sao obrigatorios")
		flag.Usage()
		os.Exit(2)
	}
	if *threads < 1 {
		*threads = 1
	}

	t, err := parseHash(*hashStr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "erro:", err)
		os.Exit(2)
	}

	f, err := os.Open(*wordl)
	if err != nil {
		fmt.Fprintln(os.Stderr, "erro: nao foi possivel abrir wordlist:", err)
		os.Exit(2)
	}
	defer f.Close()

	emit := func(e event) {
		if *asJSON {
			b, _ := json.Marshal(e)
			fmt.Println(string(b))
		}
	}

	jobs := make(chan string, 1024)
	var found int32
	var foundPass atomic.Value
	var tried uint64
	var wg sync.WaitGroup

	worker := func() {
		defer wg.Done()
		for cand := range jobs {
			if atomic.LoadInt32(&found) != 0 {
				return
			}
			list := []string{cand}
			if *rules {
				list = applyRules(cand)
			}
			for _, p := range list {
				atomic.AddUint64(&tried, 1)
				if check(t, p) {
					if atomic.CompareAndSwapInt32(&found, 0, 1) {
						foundPass.Store(p)
					}
					return
				}
			}
		}
	}

	wg.Add(*threads)
	for i := 0; i < *threads; i++ {
		go worker()
	}

	if !*quiet {
		emit(event{Event: "start", Message: "iniciando ataque de dicionario"})
	}

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		if atomic.LoadInt32(&found) != 0 {
			break
		}
		line := strings.TrimRight(sc.Text(), "\r\n")
		jobs <- line
	}
	close(jobs)
	wg.Wait()

	if atomic.LoadInt32(&found) != 0 {
		p, _ := foundPass.Load().(string)
		if *asJSON {
			emit(event{Event: "cracked", Password: p, Tried: atomic.LoadUint64(&tried)})
		} else {
			fmt.Printf("CRACKED: %s\n", p)
		}
		return
	}

	if *asJSON {
		emit(event{Event: "not_found", Tried: atomic.LoadUint64(&tried), Message: "nao quebrado"})
	} else {
		fmt.Println("nao quebrado")
	}
	os.Exit(1)
}
