package main

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	crmd5 "crypto/md5"
	"crypto/rc4"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/bits"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"
)

func md4sum(data []byte) [16]byte {
	var h0, h1, h2, h3 uint32 = 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476

	msg := append([]byte{}, data...)
	origLenBits := uint64(len(data)) * 8
	msg = append(msg, 0x80)
	for len(msg)%64 != 56 {
		msg = append(msg, 0x00)
	}
	var lenBytes [8]byte
	for i := 0; i < 8; i++ {
		lenBytes[i] = byte(origLenBits >> (8 * uint(i)))
	}
	msg = append(msg, lenBytes[:]...)

	F := func(x, y, z uint32) uint32 { return (x & y) | (^x & z) }
	G := func(x, y, z uint32) uint32 { return (x & y) | (x & z) | (y & z) }
	H := func(x, y, z uint32) uint32 { return x ^ y ^ z }

	for chunkStart := 0; chunkStart < len(msg); chunkStart += 64 {
		chunk := msg[chunkStart : chunkStart+64]
		var X [16]uint32
		for i := 0; i < 16; i++ {
			X[i] = uint32(chunk[i*4]) | uint32(chunk[i*4+1])<<8 | uint32(chunk[i*4+2])<<16 | uint32(chunk[i*4+3])<<24
		}

		a, b, c, d := h0, h1, h2, h3

		r1 := []uint32{3, 7, 11, 19}
		for i := 0; i < 16; i++ {
			k := i
			var aa, bb, cc, dd *uint32
			switch i % 4 {
			case 0:
				aa, bb, cc, dd = &a, &b, &c, &d
			case 1:
				aa, bb, cc, dd = &d, &a, &b, &c
			case 2:
				aa, bb, cc, dd = &c, &d, &a, &b
			case 3:
				aa, bb, cc, dd = &b, &c, &d, &a
			}
			*aa = bits.RotateLeft32(*aa+F(*bb, *cc, *dd)+X[k], int(r1[i%4]))
		}

		r2order := []int{0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15}
		r2 := []uint32{3, 5, 9, 13}
		for i := 0; i < 16; i++ {
			k := r2order[i]
			var aa, bb, cc, dd *uint32
			switch i % 4 {
			case 0:
				aa, bb, cc, dd = &a, &b, &c, &d
			case 1:
				aa, bb, cc, dd = &d, &a, &b, &c
			case 2:
				aa, bb, cc, dd = &c, &d, &a, &b
			case 3:
				aa, bb, cc, dd = &b, &c, &d, &a
			}
			*aa = bits.RotateLeft32(*aa+G(*bb, *cc, *dd)+X[k]+0x5a827999, int(r2[i%4]))
		}

		r3order := []int{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15}
		r3 := []uint32{3, 9, 11, 15}
		for i := 0; i < 16; i++ {
			k := r3order[i]
			var aa, bb, cc, dd *uint32
			switch i % 4 {
			case 0:
				aa, bb, cc, dd = &a, &b, &c, &d
			case 1:
				aa, bb, cc, dd = &d, &a, &b, &c
			case 2:
				aa, bb, cc, dd = &c, &d, &a, &b
			case 3:
				aa, bb, cc, dd = &b, &c, &d, &a
			}
			*aa = bits.RotateLeft32(*aa+H(*bb, *cc, *dd)+X[k]+0x6ed9eba1, int(r3[i%4]))
		}

		h0 += a
		h1 += b
		h2 += c
		h3 += d
	}

	var out [16]byte
	putU32 := func(dst []byte, v uint32) {
		dst[0] = byte(v)
		dst[1] = byte(v >> 8)
		dst[2] = byte(v >> 16)
		dst[3] = byte(v >> 24)
	}
	putU32(out[0:4], h0)
	putU32(out[4:8], h1)
	putU32(out[8:12], h2)
	putU32(out[12:16], h3)
	return out
}

func ntlmHash(password string) [16]byte {
	u16 := utf16.Encode([]rune(password))
	buf := make([]byte, 0, len(u16)*2)
	for _, v := range u16 {
		buf = append(buf, byte(v), byte(v>>8))
	}
	return md4sum(buf)
}

func hmacMD5(key, msg []byte) []byte {
	m := hmac.New(crmd5.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

type krbHash struct {
	User     string
	Realm    string
	SPN      string
	Checksum []byte
	Edata2   []byte
}

func parseKrbHash(line string) (*krbHash, error) {
	line = strings.TrimSpace(line)
	const prefix = "$krb5tgs$23$"
	if !strings.HasPrefix(line, prefix) {
		return nil, fmt.Errorf("prefixo invalido, esperado %s", prefix)
	}
	rest := line[len(prefix):]
	parts := strings.SplitN(rest, "*", 3)
	if len(parts) < 3 {
		return nil, fmt.Errorf("formato invalido: esperados campos entre asteriscos")
	}
	userRealmSpn := parts[1]
	tail := parts[2]

	fields := strings.SplitN(userRealmSpn, "$", 3)
	if len(fields) < 3 {
		return nil, fmt.Errorf("campo user$realm$spn invalido")
	}
	user, realm, spn := fields[0], fields[1], fields[2]

	tailFields := strings.Split(tail, "$")
	var cleaned []string
	for _, f := range tailFields {
		if f != "" {
			cleaned = append(cleaned, f)
		}
	}
	if len(cleaned) < 2 {
		return nil, fmt.Errorf("nao foi possivel extrair checksum/edata2")
	}
	checksumHex := cleaned[0]
	edata2Hex := strings.Join(cleaned[1:], "")

	checksum, err := hex.DecodeString(checksumHex)
	if err != nil || len(checksum) != 16 {
		return nil, fmt.Errorf("checksum invalido (precisa ser 32 hex chars / 16 bytes): %v", err)
	}
	edata2, err := hex.DecodeString(edata2Hex)
	if err != nil {
		return nil, fmt.Errorf("edata2 invalido: %v", err)
	}

	return &krbHash{User: user, Realm: realm, SPN: spn, Checksum: checksum, Edata2: edata2}, nil
}

var usageBytes = []byte{0x02, 0x00, 0x00, 0x00}

func tryPassword(h *krbHash, password string) (bool, error) {
	ntlm := ntlmHash(password)
	k1 := hmacMD5(ntlm[:], usageBytes)
	k3 := hmacMD5(k1, h.Checksum)

	cipher, err := rc4.NewCipher(k3)
	if err != nil {
		return false, err
	}
	plaintext := make([]byte, len(h.Edata2))
	cipher.XORKeyStream(plaintext, h.Edata2)

	calc := hmacMD5(k1, plaintext)
	return bytes.Equal(calc[:16], h.Checksum), nil
}

type event struct {
	Type     string `json:"type"`
	Message  string `json:"message,omitempty"`
	Password string `json:"password,omitempty"`
	Tried    int64  `json:"tried,omitempty"`
	Time     string `json:"time"`
}

func emit(jsonOut bool, enc *json.Encoder, typ, msg, pass string, tried int64) {
	if jsonOut {
		e := event{Type: typ, Message: msg, Password: pass, Tried: tried, Time: time.Now().Format(time.RFC3339)}
		_ = enc.Encode(e)
	} else {
		switch typ {
		case "progress":
			fmt.Fprintf(os.Stderr, "[progresso] %d tentativas...\n", tried)
		case "found":
			fmt.Printf("SENHA ENCONTRADA: %s\n", pass)
		case "notfound":
			fmt.Println("nenhuma senha encontrada")
		case "error":
			fmt.Fprintln(os.Stderr, "erro:", msg)
		case "info":
			fmt.Fprintln(os.Stderr, msg)
		}
	}
}

func main() {
	hashFile := flag.String("hash", "", "Arquivo contendo a linha do hash $krb5tgs$23$*user$realm$spn*$checksum$edata2 (obrigatorio)")
	wordlist := flag.String("w", "", "Wordlist, uma senha candidata por linha (obrigatorio)")
	outFile := flag.String("o", "", "Arquivo para gravar a senha encontrada (opcional)")
	threads := flag.Int("t", runtime.NumCPU(), "Numero de workers paralelos")
	jsonOut := flag.Bool("json", false, "Saida em NDJSON (um objeto JSON por linha) em vez de texto legivel")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "krbtgscrack - quebra offline por dicionario de hashes Kerberoast $krb5tgs$23$ (RC4-HMAC/etype 23)\n\n")
		fmt.Fprintf(os.Stderr, "Uso: krbtgscrack -hash <arquivo> -w <wordlist> [-o saida.txt] [-t N] [-json]\n\n")
		fmt.Fprintf(os.Stderr, "Flags:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExemplo:\n  krbtgscrack -hash hash.txt -w rockyou.txt -t 8 -json\n")
		fmt.Fprintf(os.Stderr, "\nFormato do -json: NDJSON com campos type (progress|found|notfound|error|info), message, password, tried, time.\n")
	}
	flag.Parse()

	enc := json.NewEncoder(os.Stdout)

	if *hashFile == "" || *wordlist == "" {
		flag.Usage()
		os.Exit(2)
	}

	hashData, err := os.ReadFile(*hashFile)
	if err != nil {
		emit(*jsonOut, enc, "error", fmt.Sprintf("falha ao ler arquivo de hash: %v", err), "", 0)
		os.Exit(1)
	}
	line := ""
	for _, l := range strings.Split(string(hashData), "\n") {
		l = strings.TrimSpace(l)
		if l != "" {
			line = l
			break
		}
	}
	if line == "" {
		emit(*jsonOut, enc, "error", "arquivo de hash vazio", "", 0)
		os.Exit(1)
	}

	h, err := parseKrbHash(line)
	if err != nil {
		emit(*jsonOut, enc, "error", fmt.Sprintf("falha ao parsear hash: %v", err), "", 0)
		os.Exit(1)
	}
	emit(*jsonOut, enc, "info", fmt.Sprintf("alvo: user=%s realm=%s spn=%s", h.User, h.Realm, h.SPN), "", 0)

	wf, err := os.Open(*wordlist)
	if err != nil {
		emit(*jsonOut, enc, "error", fmt.Sprintf("falha ao abrir wordlist: %v", err), "", 0)
		os.Exit(1)
	}
	defer wf.Close()

	numWorkers := *threads
	if numWorkers < 1 {
		numWorkers = 1
	}

	lines := make(chan string, 4096)
	found := make(chan string, 1)
	done := make(chan struct{})
	var doneOnce sync.Once
	var tried int64
	var wg sync.WaitGroup

	for i := 0; i < numWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for pw := range lines {
				select {
				case <-done:
					return
				default:
				}
				ok, err := tryPassword(h, pw)
				n := atomic.AddInt64(&tried, 1)
				if n%1000 == 0 {
					emit(*jsonOut, enc, "progress", "", "", n)
				}
				if err != nil {
					continue
				}
				if ok {
					select {
					case found <- pw:
					default:
					}
					doneOnce.Do(func() { close(done) })
					return
				}
			}
		}()
	}

	go func() {
		sc := bufio.NewScanner(wf)
		sc.Buffer(make([]byte, 1024*1024), 1024*1024)
		for sc.Scan() {
			pw := sc.Text()
			if pw == "" {
				continue
			}
			select {
			case <-done:
				close(lines)
				return
			case lines <- pw:
			}
		}
		close(lines)
	}()

	wg.Wait()

	var result string
	select {
	case result = <-found:
	default:
	}

	finalTried := atomic.LoadInt64(&tried)

	if result != "" {
		emit(*jsonOut, enc, "found", "", result, finalTried)
		if *outFile != "" {
			if err := os.WriteFile(*outFile, []byte(result+"\n"), 0600); err != nil {
				emit(*jsonOut, enc, "error", fmt.Sprintf("falha ao gravar saida: %v", err), "", 0)
			}
		}
		os.Exit(0)
	}

	emit(*jsonOut, enc, "notfound", "", "", finalTried)
	os.Exit(1)
}
