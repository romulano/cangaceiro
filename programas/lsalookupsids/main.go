// lsalookupsids: traduz SIDs em nomes via LSARPC sobre SMB2 com sessão nula.
// Uso exclusivo em ambientes com autorização.
package main

import (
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

type config struct {
	target    string
	port      int
	domainSID string
	start     uint64
	end       uint64
	batch     int
	timeout   time.Duration
	verbose   bool
	json      bool
}

// output concentra a emissão: NDJSON em stdout, ou resultados em stdout e etapas em stderr.
type output struct {
	json    bool
	target  string
	timeout time.Duration
	enc     *json.Encoder
}

func (o *output) event(name string, fields map[string]any) {
	fields["event"] = name
	fields["target"] = o.target
	_ = o.enc.Encode(fields)
}

// step registra o resultado de uma etapa e devolve o erro já contextualizado.
func (o *output) step(name, detail string, err error) error {
	if err != nil {
		msg := explain(err, o.timeout)
		if o.json {
			o.event("step", map[string]any{"step": name, "status": "fail", "error": msg})
		} else {
			fmt.Fprintf(os.Stderr, "[-] %-16s FALHA  %s\n", name, msg)
		}
		return fmt.Errorf("etapa %s: %s", name, msg)
	}
	if o.json {
		o.event("step", map[string]any{"step": name, "status": "ok", "detail": detail})
	} else {
		fmt.Fprintf(os.Stderr, "[+] %-16s OK     %s\n", name, detail)
	}
	return nil
}

func explain(err error, timeout time.Duration) string {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return fmt.Sprintf("timeout de rede (limite %s por operação): %v", timeout, err)
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "conexão encerrada pelo servidor"
	}
	return err.Error()
}

func usage() {
	w := flag.CommandLine.Output()
	fmt.Fprintln(w, "lsalookupsids - traduz SIDs em nomes via LSARPC (LsarLookupSids) com sessão nula SMB2")
	fmt.Fprintln(w, "Use somente em ambientes com autorização.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Uso:")
	fmt.Fprintln(w, "  lsalookupsids -target <ip> [-domain-sid <SID>] [-start 1000] [-end 1200] [opções]")
	fmt.Fprintln(w, "  lsalookupsids <ip> [opções]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Opções:")
	flag.PrintDefaults()
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Exemplos:")
	fmt.Fprintln(w, "  lsalookupsids -target 192.0.2.10 -start 500 -end 1500")
	fmt.Fprintln(w, "  lsalookupsids -target 192.0.2.10 -domain-sid S-1-5-32 -start 544 -end 582 -json")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Códigos de saída: 0 sucesso, 1 falha em alguma etapa, 2 erro de uso")
}

func usageError(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "erro de uso: "+format+"\n", a...)
	fmt.Fprintln(os.Stderr, "use -h para ajuda")
	os.Exit(2)
}

func main() {
	var cfg config
	flag.StringVar(&cfg.target, "target", "", "IP ou hostname do alvo (obrigatório; também aceito como primeiro argumento)")
	flag.IntVar(&cfg.port, "port", 445, "porta TCP do SMB")
	flag.StringVar(&cfg.domainSID, "domain-sid", "", "SID base, ex.: S-1-5-21-1-2-3 (se omitido, é consultado no alvo)")
	flag.Uint64Var(&cfg.start, "start", 1000, "primeiro RID do intervalo")
	flag.Uint64Var(&cfg.end, "end", 1200, "último RID do intervalo (inclusivo)")
	flag.IntVar(&cfg.batch, "batch", 100, "quantidade de SIDs por chamada LsarLookupSids (1 a 1000)")
	flag.DurationVar(&cfg.timeout, "timeout", 10*time.Second, "timeout da conexão e de cada operação de rede")
	flag.BoolVar(&cfg.verbose, "verbose", false, "mostra também os RIDs não mapeados")
	flag.BoolVar(&cfg.json, "json", false, "saída NDJSON em stdout (um objeto por linha)")
	flag.Usage = usage

	args := os.Args[1:]
	positional := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		positional, args = args[0], args[1:]
	}
	_ = flag.CommandLine.Parse(args) // ExitOnError: erro sai com 2, -h sai com 0
	rest := flag.Args()
	if positional == "" && cfg.target == "" && len(rest) == 1 {
		positional, rest = rest[0], nil
	}
	if len(rest) > 0 {
		usageError("argumento inesperado: %s", rest[0])
	}
	if positional != "" {
		if cfg.target != "" {
			usageError("alvo informado duas vezes")
		}
		cfg.target = positional
	}

	switch {
	case cfg.target == "":
		usageError("-target é obrigatório")
	case cfg.port < 1 || cfg.port > 65535:
		usageError("-port deve estar entre 1 e 65535")
	case cfg.start > 0xFFFFFFFF || cfg.end > 0xFFFFFFFF:
		usageError("RIDs devem caber em 32 bits")
	case cfg.start > cfg.end:
		usageError("-start não pode ser maior que -end")
	case cfg.batch < 1 || cfg.batch > 1000:
		usageError("-batch deve estar entre 1 e 1000")
	case cfg.timeout <= 0:
		usageError("-timeout deve ser positivo")
	}
	var base *sid
	if cfg.domainSID != "" {
		s, err := parseSID(cfg.domainSID)
		if err != nil {
			usageError("-domain-sid inválido: %v", err)
		}
		if len(s.sub) > 14 {
			usageError("-domain-sid tem subautoridades demais para receber um RID")
		}
		base = &s
	}

	out := &output{json: cfg.json, target: cfg.target, timeout: cfg.timeout, enc: json.NewEncoder(os.Stdout)}
	out.enc.SetEscapeHTML(false)

	resolved, queried, err := run(cfg, base, out)
	if cfg.json {
		f := map[string]any{"success": err == nil, "queried": queried, "resolved": resolved}
		if err != nil {
			f["error"] = err.Error()
		}
		out.event("summary", f)
	} else if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Falha na %v (consultados: %d, resolvidos: %d)\n", err, queried, resolved)
	} else {
		fmt.Fprintf(os.Stderr, "[*] Concluído: %d RIDs consultados, %d resolvidos\n", queried, resolved)
	}
	if err != nil {
		os.Exit(1)
	}
}

func run(cfg config, base *sid, out *output) (resolved, queried int, err error) {
	addr := net.JoinHostPort(cfg.target, strconv.Itoa(cfg.port))
	conn, err := net.DialTimeout("tcp", addr, cfg.timeout)
	if err = out.step("connect", addr, err); err != nil {
		return
	}
	defer conn.Close()
	c := &smbClient{conn: conn, timeout: cfg.timeout}

	detail, err := c.negotiate()
	if err = out.step("negotiate", detail, err); err != nil {
		return
	}
	detail, err = c.sessionSetup()
	if err = out.step("session_setup", detail, err); err != nil {
		return
	}
	err = c.treeConnect(cfg.target)
	if err = out.step("tree_connect", "IPC$", err); err != nil {
		return
	}
	err = c.openPipe("lsarpc")
	if err = out.step("pipe_open", "lsarpc", err); err != nil {
		return
	}
	r := &rpcClient{pipe: c, maxFrag: defaultFrag}
	err = r.bind()
	if err = out.step("rpc_bind", "LSARPC v0.0", err); err != nil {
		return
	}
	handle, access, err := r.openPolicy()
	if err = out.step("open_policy", fmt.Sprintf("acesso 0x%08x", access), err); err != nil {
		return
	}
	defer r.closeHandle(handle)

	if base == nil {
		name, s, qerr := r.accountDomain(handle)
		if qerr == nil && len(s.sub) > 14 {
			qerr = errors.New("SID de domínio inesperado: " + s.String())
		}
		if err = out.step("query_domain_sid", name+" "+s.String(), qerr); err != nil {
			return
		}
		if out.json {
			out.event("domain", map[string]any{"domain": name, "sid": s.String()})
		}
		base = &s
	}

	for first := cfg.start; first <= cfg.end; first += uint64(cfg.batch) {
		last := min(first+uint64(cfg.batch)-1, cfg.end)
		sids := make([]sid, 0, last-first+1)
		for rid := first; rid <= last; rid++ {
			sids = append(sids, base.child(uint32(rid)))
		}
		names, lerr := r.lookupSids(handle, sids)
		if lerr != nil {
			err = out.step("lookupsids", "", fmt.Errorf("RIDs %d-%d: %w", first, last, lerr))
			return
		}
		queried += len(sids)
		for i, n := range names {
			rid := first + uint64(i)
			if !n.mapped() {
				if cfg.verbose {
					printUnmapped(out, rid, sids[i], n)
				}
				continue
			}
			resolved++
			printResult(out, rid, sids[i], n)
		}
	}
	err = out.step("lookupsids", fmt.Sprintf("%d de %d RIDs resolvidos", resolved, queried), nil)
	return
}

func printResult(out *output, rid uint64, s sid, n translatedName) {
	full := n.name
	if n.domain != "" {
		full = n.domain + "\\" + n.name
	}
	if out.json {
		out.event("result", map[string]any{
			"rid": rid, "sid": s.String(), "domain": n.domain, "name": n.name,
			"account": full, "type": sidTypeName(n.use), "type_id": n.use,
		})
		return
	}
	fmt.Printf("%d\t%s\t%s\t%s\n", rid, s, clean(full), sidTypeName(n.use))
}

func printUnmapped(out *output, rid uint64, s sid, n translatedName) {
	if out.json {
		out.event("unmapped", map[string]any{"rid": rid, "sid": s.String(), "type": sidTypeName(n.use)})
		return
	}
	fmt.Fprintf(os.Stderr, "[ ] %d\t%s\tnão mapeado (%s)\n", rid, s, sidTypeName(n.use))
}

// clean remove caracteres de controle vindos do servidor antes de ir ao terminal.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) {
			return '?'
		}
		return r
	}, s)
}
