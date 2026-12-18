package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

const tool = `kdcprobe`

var jsonOut bool

func emit(kind string, f map[string]any) {
	if f == nil {
		f = map[string]any{}
	}
	f[`kind`] = kind
	f[`tool`] = tool
	if jsonOut {
		b, err := json.Marshal(f)
		if err == nil {
			fmt.Println(string(b))
		}
		return
	}
	parts := []string{kind}
	for _, k := range []string{`sev`, `title`, `msg`, `detail`} {
		if v, ok := f[k]; ok {
			parts = append(parts, fmt.Sprint(v))
		}
	}
	fmt.Println(strings.Join(parts, ` | `))
}

func tlv(tag byte, c []byte) []byte {
	n := len(c)
	var h []byte
	switch {
	case n < 128:
		h = []byte{tag, byte(n)}
	case n < 256:
		h = []byte{tag, 0x81, byte(n)}
	default:
		h = []byte{tag, 0x82, byte(n >> 8), byte(n)}
	}
	return append(h, c...)
}

func derInt(v int64) []byte {
	var b []byte
	if v == 0 {
		b = []byte{0}
	} else {
		for x := v; x > 0; x >>= 8 {
			b = append([]byte{byte(x & 0xff)}, b...)
		}
		if b[0]&0x80 != 0 {
			b = append([]byte{0}, b...)
		}
	}
	return tlv(0x02, b)
}

func ctx(n byte, c []byte) []byte { return tlv(0xA0|n, c) }

func seq(parts ...[]byte) []byte { return tlv(0x30, bytes.Join(parts, nil)) }

func gstr(s string) []byte { return tlv(0x1B, []byte(s)) }

func princ(t int64, names ...string) []byte {
	var ns [][]byte
	for _, n := range names {
		ns = append(ns, gstr(n))
	}
	return seq(ctx(0, derInt(t)), ctx(1, seq(ns...)))
}

func buildASReq(realm, user string, nonce int64) []byte {
	body := seq(
		ctx(0, tlv(0x03, []byte{0x00, 0x40, 0x00, 0x00, 0x00})),
		ctx(1, princ(1, user)),
		ctx(2, gstr(realm)),
		ctx(3, princ(2, `krbtgt`, realm)),
		ctx(5, tlv(0x18, []byte(`20370913024805Z`))),
		ctx(7, derInt(nonce)),
		ctx(8, seq(derInt(18), derInt(17), derInt(23))),
	)
	req := seq(ctx(1, derInt(5)), ctx(2, derInt(10)), ctx(4, body))
	return tlv(0x6A, req)
}

func rd(b []byte) (tag byte, val, rest []byte, ok bool) {
	if len(b) < 2 {
		return
	}
	tag = b[0]
	l := int(b[1])
	i := 2
	if l&0x80 != 0 {
		nb := l & 0x7f
		if nb == 0 || nb > 3 || len(b) < 2+nb {
			return
		}
		l = 0
		for k := 0; k < nb; k++ {
			l = l<<8 | int(b[2+k])
		}
		i = 2 + nb
	}
	if l < 0 || len(b) < i+l {
		return
	}
	return tag, b[i : i+l], b[i+l:], true
}

func fields(b []byte) map[byte][]byte {
	m := map[byte][]byte{}
	for len(b) > 0 {
		t, v, rest, ok := rd(b)
		if !ok {
			break
		}
		if t&0xE0 == 0xA0 {
			m[t&0x1F] = v
		}
		b = rest
	}
	return m
}

func intOf(b []byte) (int64, bool) {
	t, v, _, ok := rd(b)
	if !ok || t != 0x02 || len(v) == 0 || len(v) > 8 {
		return 0, false
	}
	var x int64
	if v[0]&0x80 != 0 {
		x = -1
	}
	for _, c := range v {
		x = x<<8 | int64(c)
	}
	return x, true
}

func strOf(b []byte) string {
	_, v, _, ok := rd(b)
	if !ok {
		return ``
	}
	return string(v)
}

type result struct {
	kind     string
	code     int64
	realm    string
	etext    string
	padata   []int64
	etypes   []int64
	encEtype int64
}

func parseEData(b []byte, r *result) {
	_, oct, _, ok := rd(b)
	if !ok {
		return
	}
	_, md, _, ok2 := rd(oct)
	if !ok2 {
		return
	}
	rest := md
	for len(rest) > 0 {
		_, pv, nx, ok := rd(rest)
		if !ok {
			break
		}
		rest = nx
		pf := fields(pv)
		pt, _ := intOf(pf[1])
		r.padata = append(r.padata, pt)
		if pt == 19 {
			_, ov, _, ok := rd(pf[2])
			if !ok {
				continue
			}
			_, sq, _, ok := rd(ov)
			if !ok {
				continue
			}
			for len(sq) > 0 {
				_, ev, nx2, ok := rd(sq)
				if !ok {
					break
				}
				sq = nx2
				if et, okk := intOf(fields(ev)[0]); okk {
					r.etypes = append(r.etypes, et)
				}
			}
		}
	}
}

func parse(b []byte) *result {
	r := &result{kind: `unknown`}
	t, v, _, ok := rd(b)
	if !ok {
		return r
	}
	_, sv, _, ok2 := rd(v)
	if !ok2 {
		return r
	}
	f := fields(sv)
	switch t {
	case 0x7E:
		r.kind = `error`
		r.code, _ = intOf(f[6])
		r.realm = strOf(f[9])
		r.etext = strOf(f[11])
		if ed, has := f[12]; has {
			parseEData(ed, r)
		}
	case 0x6B:
		r.kind = `asrep`
		r.realm = strOf(f[3])
		if _, ep, _, ok := rd(f[6]); ok {
			r.encEtype, _ = intOf(fields(ep)[0])
		}
	}
	return r
}

func exchange(addr string, req []byte, to time.Duration) ([]byte, error) {
	c, err := net.DialTimeout(`tcp`, addr, to)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(to))
	hdr := make([]byte, 4)
	binary.BigEndian.PutUint32(hdr, uint32(len(req)))
	if _, err := c.Write(append(hdr, req...)); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(c, hdr); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr)
	if n == 0 || n > 65535 {
		return nil, fmt.Errorf(`tamanho de resposta invalido: %d`, n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func attempt(addr, realm, user string, to time.Duration) (*result, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(0x7fffffff))
	if err != nil {
		return nil, err
	}
	resp, err := exchange(addr, buildASReq(realm, user, n.Int64()), to)
	if err != nil {
		return nil, err
	}
	return parse(resp), nil
}

func etName(e int64) string {
	switch e {
	case 1:
		return `des-cbc-crc`
	case 2:
		return `des-cbc-md4`
	case 3:
		return `des-cbc-md5`
	case 17:
		return `aes128-cts`
	case 18:
		return `aes256-cts`
	case 23:
		return `rc4-hmac`
	}
	return `etype-` + strconv.FormatInt(e, 10)
}

func main() {
	defer func() {
		if r := recover(); r != nil {
			emit(`log`, map[string]any{`msg`: fmt.Sprint(`erro interno: `, r)})
		}
	}()
	flag.CommandLine.SetOutput(os.Stdout)
	port := flag.Int(`port`, 88, `porta TCP do KDC`)
	timeout := flag.Duration(`timeout`, 5*time.Second, `limite por conexao`)
	realmF := flag.String(`realm`, ``, `realm Kerberos; vazio = tenta descobrir pela resposta do KDC`)
	user := flag.String(`user`, `krbprobe`, `unico principal a consultar (padrao: inexistente, serve de controle negativo)`)
	flag.BoolVar(&jsonOut, `json`, false, `emite NDJSON em stdout`)
	flag.Usage = func() {
		fmt.Println(`kdcprobe - sonda Kerberos (KDC) sem credencial: envia um unico AS-REQ sem pre-autenticacao.`)
		fmt.Println(`Descobre realm, etypes anunciados e se o principal consultado dispensa pre-autenticacao (AS-REP roastable). Nao coleta hash, nao itera usuarios nem senhas.`)
		fmt.Println(`uso: kdcprobe [flags] host[:porta]   (as flags vem ANTES do alvo)`)
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() < 1 {
		emit(`log`, map[string]any{`msg`: `alvo ausente: uso kdcprobe [flags] host`})
		return
	}
	host := flag.Arg(0)
	p := *port
	if h, ps, err := net.SplitHostPort(host); err == nil {
		host = h
		if n, e := strconv.Atoi(ps); e == nil {
			p = n
		}
	}
	addr := net.JoinHostPort(host, strconv.Itoa(p))

	realm := *realmF
	guessed := realm == ``
	if guessed {
		realm = `PROBE.INVALID`
	}
	res, err := attempt(addr, realm, *user, *timeout)
	if err != nil {
		emit(`log`, map[string]any{`msg`: `sem resposta Kerberos em ` + addr + `: ` + err.Error(), `host`: host, `port`: p})
		return
	}
	if res.kind == `unknown` {
		emit(`log`, map[string]any{`msg`: `porta respondeu, mas nao parece Kerberos (resposta nao reconhecida)`, `host`: host, `port`: p})
		return
	}
	emit(`port`, map[string]any{`host`: host, `port`: p, `service`: `kerberos-sec`, `detail`: `KDC respondeu a AS-REQ anonimo via TCP`})

	learned := false
	if guessed && res.realm != `` && !strings.EqualFold(res.realm, realm) {
		realm = res.realm
		learned = true
		if r2, e := attempt(addr, realm, *user, *timeout); e == nil && r2.kind != `unknown` {
			res = r2
		}
	}

	var names []string
	for _, e := range res.etypes {
		names = append(names, etName(e))
	}
	summary := fmt.Sprintf(`realm=%s user=%s resposta=%s codigo=%d etypes=[%s] padata=%v texto=%q`,
		realm, *user, res.kind, res.code, strings.Join(names, `,`), res.padata, res.etext)
	confirmed := res.kind == `asrep` || (res.kind == `error` && (res.code == 6 || res.code == 25 || res.code == 24 || res.code == 18))

	if !confirmed {
		msg := `KDC responde, mas o realm nao foi confirmado; passe -realm com o realm correto. ` + summary
		if learned {
			msg += ` (realm sugerido pelo KDC, nao confirmado)`
		}
		emit(`log`, map[string]any{`msg`: msg, `host`: host, `port`: p})
		return
	}

	emit(`finding`, map[string]any{
		`sev`:    `info`,
		`title`:  `KDC Kerberos exposto responde sem credencial (realm ` + realm + `)`,
		`detail`: summary + `. O principal consultado nao existe quando codigo=6 (controle negativo esperado); codigo=25 indica que existe e exige pre-autenticacao.`,
		`host`:   host,
		`port`:   p,
	})

	for _, e := range res.etypes {
		if e == 1 || e == 2 || e == 3 {
			emit(`finding`, map[string]any{
				`sev`:    `low`,
				`title`:  `KDC anuncia etype DES (` + etName(e) + `) para ` + realm,
				`detail`: `ETYPE-INFO2 devolvido pelo KDC lista criptografia DES, fraca e obsoleta. ` + summary,
				`host`:   host,
				`port`:   p,
			})
			break
		}
	}

	if res.kind == `asrep` {
		emit(`finding`, map[string]any{
			`sev`:    `med`,
			`title`:  `Conta ` + *user + `@` + realm + ` nao exige pre-autenticacao (AS-REP roastable)`,
			`detail`: fmt.Sprintf(`O KDC devolveu AS-REP a um AS-REQ sem padata para o principal %s. A parte cifrada (etype %s) e quebravel offline por quem a obtiver. O hash nao foi coletado. O controle negativo e o mesmo pedido com um principal inexistente, que retorna KRB-ERROR codigo 6.`, *user, etName(res.encEtype)),
			`host`:   host,
			`port`:   p,
		})
	}
}
