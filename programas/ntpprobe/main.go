package main

import (
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

const tool = `ntpprobe`
const ntpEpoch = 2208988800

var jsonOut bool

func emit(kind string, f map[string]any) {
	f[`kind`] = kind
	f[`tool`] = tool
	if jsonOut {
		b, err := json.Marshal(f)
		if err == nil {
			fmt.Println(string(b))
		}
		return
	}
	var parts []string
	for _, k := range []string{`sev`, `title`, `detail`} {
		if v, ok := f[k]; ok {
			parts = append(parts, fmt.Sprint(v))
		}
	}
	fmt.Println(`[` + kind + `] ` + strings.Join(parts, ` | `))
}

func logf(format string, a ...any) {
	emit(`log`, map[string]any{`detail`: fmt.Sprintf(format, a...)})
}

func clean(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 32 && r < 127 {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if len(out) > max {
		out = out[:max]
	}
	return out
}

func exchange(addr string, req []byte, timeout time.Duration, maxPk, maxBytes int) ([][]byte, error) {
	c, err := net.DialTimeout(`udp`, addr, timeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetWriteDeadline(time.Now().Add(timeout))
	if _, err = c.Write(req); err != nil {
		return nil, err
	}
	var out [][]byte
	total := 0
	buf := make([]byte, 65535)
	wait := timeout
	for len(out) < maxPk && total < maxBytes {
		_ = c.SetReadDeadline(time.Now().Add(wait))
		n, rerr := c.Read(buf)
		if rerr != nil {
			if len(out) > 0 {
				return out, nil
			}
			return nil, rerr
		}
		p := make([]byte, n)
		copy(p, buf[:n])
		out = append(out, p)
		total += n
		wait = 700 * time.Millisecond
		if timeout < wait {
			wait = timeout
		}
	}
	return out, nil
}

func refID(st byte, b []byte) string {
	if st <= 1 {
		return clean(string(b), 8)
	}
	return net.IP(b).String()
}

func emitPort(host string, port int, detail string, extra map[string]any) {
	f := map[string]any{`host`: host, `port`: port, `proto`: `udp`, `service`: `ntp`, `detail`: detail}
	for k, v := range extra {
		f[k] = v
	}
	emit(`port`, f)
}

func probeTime(addr, host string, port int, timeout time.Duration) bool {
	req := make([]byte, 48)
	req[0] = 0x23
	pk, err := exchange(addr, req, timeout, 1, 4096)
	if len(pk) == 0 {
		logf(`sem resposta ao pedido de hora (mode 3): %v`, err)
		return false
	}
	p := pk[0]
	if len(p) < 48 || p[0]&7 != 4 {
		logf(`resposta de %s nao parece NTP em modo servidor (len=%d)`, addr, len(p))
		return false
	}
	li := p[0] >> 6
	vn := (p[0] >> 3) & 7
	st := p[1]
	rid := refID(st, p[12:16])
	secs := int64(binary.BigEndian.Uint32(p[40:44]))
	detail := fmt.Sprintf(`ntp v%d stratum=%d refid=%s leap=%d`, vn, st, rid, li)
	if secs != 0 {
		if secs&0x80000000 == 0 {
			secs += 1 << 32
		}
		off := secs - ntpEpoch - time.Now().Unix()
		detail += fmt.Sprintf(` offset~%ds`, off)
	}
	emitPort(host, port, detail, map[string]any{`stratum`: int(st), `refid`: rid})
	if st == 0 {
		logf(`stratum 0 = Kiss-o'-Death (%s): o servidor limita ou restringe este cliente`, rid)
	}
	return true
}

func probeReadvar(addr string, timeout time.Duration) bool {
	req := []byte{0x16, 0x02, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0}
	pk, err := exchange(addr, req, timeout, 10, 16384)
	if len(pk) == 0 {
		logf(`sem resposta a consulta de controle (mode 6 readvar): %v`, err)
		return false
	}
	var data []byte
	total := 0
	refused := false
	for _, p := range pk {
		if len(p) < 12 || p[0]&7 != 6 || p[1]&0x80 == 0 {
			continue
		}
		total += len(p)
		if p[1]&0x40 != 0 {
			refused = true
			continue
		}
		cnt := int(binary.BigEndian.Uint16(p[10:12]))
		if 12+cnt > len(p) {
			cnt = len(p) - 12
		}
		data = append(data, p[12:12+cnt]...)
	}
	if len(data) == 0 {
		if refused {
			logf(`consulta de controle (mode 6 readvar) recusada: restrita a quem chega sem credencial`)
		} else {
			logf(`resposta mode 6 vazia ou inesperada`)
		}
		return true
	}
	vars := map[string]string{}
	for _, kv := range strings.Split(string(data), `,`) {
		kv = strings.TrimSpace(kv)
		i := strings.Index(kv, `=`)
		if i <= 0 {
			continue
		}
		vars[strings.ToLower(kv[:i])] = strings.Trim(strings.TrimSpace(kv[i+1:]), string(rune(34)))
	}
	var shown []string
	for _, k := range []string{`version`, `system`, `processor`, `stratum`, `refid`, `leap`} {
		if v, ok := vars[k]; ok {
			shown = append(shown, k+`=`+clean(v, 120))
		}
	}
	amp := total / len(req)
	sev := `low`
	if len(shown) == 0 {
		sev = `info`
	}
	detail := fmt.Sprintf(`readvar sem autenticacao devolveu %d bytes em %d pacote(s) para pedido de %d bytes (fator ~%dx); variaveis: %s`, total, len(pk), len(req), amp, strings.Join(shown, `; `))
	emit(`finding`, map[string]any{`sev`: sev, `title`: `ntp: consulta de controle (mode 6 readvar) responde sem autenticacao e divulga versao/SO`, `detail`: detail})
	return true
}

func probeMonlist(addr string, timeout time.Duration) bool {
	req := []byte{0x17, 0x00, 0x03, 0x2a, 0, 0, 0, 0}
	pk, err := exchange(addr, req, timeout, 100, 65536)
	if len(pk) == 0 {
		logf(`sem resposta ao monlist (mode 7): %v`, err)
		return false
	}
	total, items, npk, errCode := 0, 0, 0, 0
	for _, p := range pk {
		if len(p) < 8 || p[0]&7 != 7 || p[0]&0x80 == 0 {
			continue
		}
		e := int(p[4] >> 4)
		if e != 0 {
			errCode = e
			continue
		}
		if p[3] != 0x2a {
			continue
		}
		total += len(p)
		npk++
		items += int(p[4]&0x0f)<<8 | int(p[5])
	}
	if npk == 0 {
		if errCode != 0 {
			logf(`monlist (mode 7) recusado pelo servidor, codigo de erro %d: nao exposto`, errCode)
		} else {
			logf(`resposta mode 7 invalida ou inesperada`)
		}
		return true
	}
	amp := total / len(req)
	sev := `low`
	if items > 0 && amp >= 10 {
		sev = `med`
	}
	detail := fmt.Sprintf(`pedido de %d bytes gerou %d bytes em %d pacote(s) (fator ~%dx); %d entradas de clientes devolvidas sem autenticacao (enderecos nao coletados); leitura limitada a 100 pacotes/64KB, o total real pode ser maior`, len(req), total, npk, amp, items)
	emit(`finding`, map[string]any{`sev`: sev, `title`: `ntp: monlist (mode 7 MON_GETLIST_1) responde sem autenticacao: refletor de amplificacao DDoS e vazamento de clientes (CVE-2013-5211)`, `detail`: detail})
	return true
}

func main() {
	flag.CommandLine.SetOutput(os.Stdout)
	port := flag.Int(`port`, 123, `porta UDP do NTP`)
	timeout := flag.Duration(`timeout`, 3*time.Second, `espera por resposta em cada sonda`)
	flag.BoolVar(&jsonOut, `json`, false, `emite NDJSON em stdout, um evento por linha (kind e tool)`)
	flag.Usage = func() {
		fmt.Fprintln(os.Stdout, `ntpprobe - sonda NTP (UDP) sem credencial: hora/stratum/refid (mode 3), consulta de controle readvar (mode 6) e monlist (mode 7). So leitura; nao escreve no alvo; no maximo 3 pedidos pequenos.`)
		fmt.Fprintln(os.Stdout, `uso: ntpprobe [flags] host[:porta]  (as flags vem ANTES do alvo)`)
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() < 1 {
		flag.Usage()
		os.Exit(2)
	}
	if *timeout <= 0 {
		*timeout = 3 * time.Second
	}
	host := flag.Arg(0)
	if h, p, err := net.SplitHostPort(host); err == nil {
		host = h
		if n, e := strconv.Atoi(p); e == nil {
			*port = n
		}
	}
	host = strings.Trim(host, `[]`)
	addr := net.JoinHostPort(host, strconv.Itoa(*port))
	defer func() {
		if r := recover(); r != nil {
			logf(`erro interno: %v`, r)
		}
	}()
	logf(`sondando ntp em udp://%s`, addr)
	gotTime := probeTime(addr, host, *port, *timeout)
	gotVar := probeReadvar(addr, *timeout)
	gotMon := probeMonlist(addr, *timeout)
	if !gotTime && (gotVar || gotMon) {
		emitPort(host, *port, `ntp respondeu a consulta de controle ou monlist, mas nao ao pedido de hora`, nil)
	}
	if !gotTime && !gotVar && !gotMon {
		logf(`nenhuma resposta UDP de %s no timeout: filtrado, fechado ou restrito (UDP nao distingue os casos); nao e prova de ausencia`, addr)
	}
}
