package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

var jsonOut bool

func emit(kind string, kv ...any) {
	m := map[string]any{"kind": kind, "tool": "rpcmap"}
	for i := 0; i+1 < len(kv); i += 2 {
		if k, ok := kv[i].(string); ok {
			m[k] = kv[i+1]
		}
	}
	if jsonOut {
		b, err := json.Marshal(m)
		if err == nil {
			fmt.Println(string(b))
		}
		return
	}
	if kind == "finding" {
		fmt.Println(fmt.Sprintf("[%v] %v - %v", m["sev"], m["title"], m["detail"]))
		return
	}
	if msg, ok := m["msg"]; ok {
		fmt.Println(fmt.Sprintf("%s: %v", kind, msg))
		return
	}
	fmt.Println(kind, m)
}

type entry struct{ Prog, Vers, Prot, Port uint32 }

type export struct {
	Path   string
	Groups []string
}

var names = map[uint32]string{
	100000: "portmapper", 100001: "rstatd", 100002: "rusersd", 100003: "nfs",
	100004: "ypserv", 100005: "mountd", 100007: "ypbind", 100008: "walld",
	100011: "rquotad", 100012: "sprayd", 100017: "rexd", 100021: "nlockmgr",
	100024: "status", 100026: "bootparam", 100068: "cmsd", 100069: "ypxfrd",
	100083: "ttdbserverd", 100227: "nfs_acl", 100232: "sadmind", 100300: "nisd",
}

var legacy = map[uint32]bool{
	100002: true, 100004: true, 100008: true, 100012: true, 100017: true,
	100026: true, 100068: true, 100069: true, 100083: true, 100232: true, 100300: true,
}

func pad4(n int) int { return (4 - n%4) % 4 }

func protoName(p uint32) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	}
	return fmt.Sprintf("proto%d", p)
}

func readRecord(c net.Conn) ([]byte, error) {
	var out []byte
	for i := 0; i < 64; i++ {
		var h [4]byte
		if _, err := io.ReadFull(c, h[:]); err != nil {
			return nil, err
		}
		v := binary.BigEndian.Uint32(h[:])
		n := int(v & 0x7fffffff)
		if len(out)+n > 1<<20 {
			return nil, errors.New("resposta grande demais")
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(c, buf); err != nil {
			return nil, err
		}
		out = append(out, buf...)
		if v&0x80000000 != 0 {
			return out, nil
		}
	}
	return nil, errors.New("fragmentos demais")
}

func call(c net.Conn, to time.Duration, prog, vers, proc uint32, args []byte) ([]byte, error) {
	xid := uint32(time.Now().UnixNano())
	msg := make([]byte, 0, 40+len(args))
	for _, v := range []uint32{xid, 0, 2, prog, vers, proc, 0, 0, 0, 0} {
		msg = binary.BigEndian.AppendUint32(msg, v)
	}
	msg = append(msg, args...)
	rec := binary.BigEndian.AppendUint32(nil, uint32(len(msg))|0x80000000)
	rec = append(rec, msg...)
	c.SetDeadline(time.Now().Add(to))
	if _, err := c.Write(rec); err != nil {
		return nil, err
	}
	b, err := readRecord(c)
	if err != nil {
		return nil, err
	}
	if len(b) < 24 {
		return nil, errors.New("resposta RPC curta")
	}
	if binary.BigEndian.Uint32(b[0:4]) != xid || binary.BigEndian.Uint32(b[4:8]) != 1 {
		return nil, errors.New("resposta RPC inesperada (nao parece ONC RPC)")
	}
	if st := binary.BigEndian.Uint32(b[8:12]); st != 0 {
		return nil, fmt.Errorf("chamada RPC negada (reply_stat=%d)", st)
	}
	vl := int(binary.BigEndian.Uint32(b[16:20]))
	if vl < 0 || vl > 400 {
		return nil, errors.New("verifier RPC invalido")
	}
	off := 20 + vl + pad4(vl)
	if len(b) < off+4 {
		return nil, errors.New("resposta RPC truncada")
	}
	if as := binary.BigEndian.Uint32(b[off : off+4]); as != 0 {
		return nil, fmt.Errorf("RPC nao aceita (accept_stat=%d)", as)
	}
	return b[off+4:], nil
}

type rd struct {
	b   []byte
	off int
	err error
}

func (r *rd) u32() uint32 {
	if r.err != nil {
		return 0
	}
	if r.off+4 > len(r.b) {
		r.err = errors.New("XDR truncado")
		return 0
	}
	v := binary.BigEndian.Uint32(r.b[r.off:])
	r.off += 4
	return v
}

func (r *rd) str(max int) string {
	n := int(r.u32())
	if r.err != nil {
		return ""
	}
	if n < 0 || n > max || r.off+n+pad4(n) > len(r.b) {
		r.err = errors.New("XDR string invalida")
		return ""
	}
	s := string(r.b[r.off : r.off+n])
	r.off += n + pad4(n)
	return s
}

func dump(c net.Conn, to time.Duration) ([]entry, error) {
	res, err := call(c, to, 100000, 2, 4, nil)
	if err != nil {
		return nil, err
	}
	r := &rd{b: res}
	var out []entry
	for len(out) < 2000 {
		f := r.u32()
		if r.err != nil || f == 0 {
			break
		}
		a := r.u32()
		b := r.u32()
		c2 := r.u32()
		d := r.u32()
		if r.err != nil {
			break
		}
		out = append(out, entry{a, b, c2, d})
	}
	if r.err != nil && len(out) == 0 {
		return nil, r.err
	}
	return out, nil
}

func exports(c net.Conn, to time.Duration, vers uint32) ([]export, error) {
	res, err := call(c, to, 100005, vers, 5, nil)
	if err != nil {
		return nil, err
	}
	r := &rd{b: res}
	var out []export
	for len(out) < 200 {
		f := r.u32()
		if r.err != nil || f == 0 {
			break
		}
		ex := export{Path: r.str(1024)}
		for i := 0; i < 64; i++ {
			g := r.u32()
			if r.err != nil || g == 0 {
				break
			}
			ex.Groups = append(ex.Groups, r.str(255))
		}
		if r.err != nil {
			break
		}
		out = append(out, ex)
	}
	if r.err != nil && len(out) == 0 {
		return nil, r.err
	}
	return out, nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func probe(host, p string, to time.Duration, nomount bool) {
	pn, _ := strconv.Atoi(p)
	c, err := net.DialTimeout("tcp", net.JoinHostPort(host, p), to)
	if err != nil {
		emit("log", "host", host, "port", pn, "msg", "rpcbind sem resposta em TCP: "+err.Error())
		return
	}
	defer c.Close()
	es, err := dump(c, to)
	if err != nil {
		emit("log", "host", host, "port", pn, "msg", "porta aberta, mas o DUMP do portmapper v2 falhou: "+err.Error()+" - rpcbind nao confirmado")
		return
	}
	emit("port", "host", host, "port", pn, "proto", "tcp", "service", "rpcbind",
		"detail", fmt.Sprintf("portmapper respondeu DUMP sem credencial: %d registros", len(es)))

	var parts, risky []string
	var mount []entry
	other := 0
	for _, e := range es {
		n := names[e.Prog]
		if n == "" {
			n = fmt.Sprintf("prog-%d", e.Prog)
		}
		pr := protoName(e.Prot)
		txt := fmt.Sprintf("%s v%d %s/%d", n, e.Vers, pr, e.Port)
		emit("log", "host", host, "port", pn, "msg", fmt.Sprintf("registro RPC: %s (prog %d)", txt, e.Prog),
			"program", n, "prog", e.Prog, "vers", e.Vers, "proto", pr, "rpc_port", e.Port)
		parts = append(parts, txt)
		if e.Prog != 100000 {
			other++
		}
		if legacy[e.Prog] && !contains(risky, n) {
			risky = append(risky, n)
		}
		if e.Prog == 100005 && e.Prot == 6 {
			mount = append(mount, e)
		}
	}

	list := parts
	extra := ""
	if len(list) > 40 {
		extra = fmt.Sprintf(" (+%d omitidos)", len(list)-40)
		list = list[:40]
	}
	sev := "info"
	if other > 0 {
		sev = "low"
	}
	emit("finding", "host", host, "port", pn, "sev", sev,
		"title", "rpcbind exposto: mapa de servicos RPC entregue sem credencial",
		"detail", fmt.Sprintf("DUMP anonimo devolveu %d registros: %s%s. Revela quais servicos RPC rodam e em que portas, guiando o proximo passo. A exposicao como refletor UDP nao foi testada. Nenhuma credencial usada.", len(es), strings.Join(list, "; "), extra))

	if len(risky) > 0 {
		emit("finding", "host", host, "port", pn, "sev", "low",
			"title", "programas RPC historicamente problematicos registrados",
			"detail", "registrados no rpcbind: "+strings.Join(risky, ", ")+". Estar registrado nao prova vulnerabilidade; so a presenca foi observada, nada foi testado nesses programas.")
	}

	if len(mount) == 0 || nomount {
		return
	}
	best := mount[0]
	for _, m := range mount {
		if m.Vers > best.Vers {
			best = m
		}
	}
	mp := strconv.Itoa(int(best.Port))
	mc, err := net.DialTimeout("tcp", net.JoinHostPort(host, mp), to)
	if err != nil {
		emit("log", "host", host, "port", pn, "msg", "mountd registrado em "+mp+"/tcp mas inacessivel: "+err.Error())
		return
	}
	defer mc.Close()
	ex, err := exports(mc, to, best.Vers)
	if err != nil {
		emit("log", "host", host, "port", int(best.Port), "msg", "mountd EXPORT falhou: "+err.Error())
		return
	}
	if len(ex) == 0 {
		emit("log", "host", host, "port", int(best.Port), "msg", "mountd respondeu EXPORT sem nenhum export listado")
		return
	}
	everyone := false
	var desc []string
	for _, e := range ex {
		g := "(todos)"
		if len(e.Groups) > 0 {
			g = strings.Join(e.Groups, ",")
		}
		for _, x := range e.Groups {
			if x == "*" {
				g = "(todos)"
			}
		}
		if len(e.Groups) == 0 || g == "(todos)" {
			everyone = true
		}
		desc = append(desc, e.Path+" -> "+g)
	}
	fs := "low"
	open := "nenhum export aberto a todos"
	if everyone {
		open = "ha export(s) abertos a todos (*)"
	}
	emit("finding", "host", host, "port", int(best.Port), "sev", fs,
		"title", "NFS mountd lista exports sem credencial",
		"detail", fmt.Sprintf("EXPORT anonimo devolveu %d exports: %s; %s. O mount NAO foi tentado, entao o acesso aos dados nao esta provado; a severidade sobe se um mount anonimo de export aberto a todos for confirmado.", len(ex), strings.Join(desc, "; "), open))
}

func main() {
	flag.CommandLine.SetOutput(os.Stdout)
	port := flag.Int("port", 111, "porta TCP do rpcbind")
	flag.BoolVar(&jsonOut, "json", false, "emite NDJSON em stdout (um evento por linha, com kind e tool)")
	timeout := flag.Duration("timeout", 5*time.Second, "timeout por conexao e por chamada RPC")
	nomount := flag.Bool("nomount", false, "nao consulta o mountd (MOUNTPROC_EXPORT)")
	flag.Usage = func() {
		fmt.Println("rpcmap - sonda de rpcbind/portmapper (ONC RPC sobre TCP), sem credencial")
		fmt.Println("Faz PMAPPROC_DUMP (lista programas RPC registrados) e, se houver mountd em TCP,")
		fmt.Println("MOUNTPROC_EXPORT (lista exports NFS). Somente leitura: nao monta, nao escreve, sem brute force.")
		fmt.Println("uso: rpcmap [flags] <host>   (as flags vem ANTES do alvo)")
		flag.PrintDefaults()
	}
	flag.Parse()
	arg := flag.Arg(0)
	if arg == "" {
		flag.Usage()
		os.Exit(2)
	}
	host := arg
	p := strconv.Itoa(*port)
	if h, pp, err := net.SplitHostPort(arg); err == nil {
		host, p = h, pp
	}
	probe(host, p, *timeout, *nomount)
}
