package main

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const toolName = "racer"

type listaFlag []string

func (l *listaFlag) String() string { return strings.Join(*l, ", ") }
func (l *listaFlag) Set(v string) error {
	if v = strings.TrimSpace(v); v != "" {
		*l = append(*l, v)
	}
	return nil
}

type opcoes struct {
	arquivos listaFlag
	n        int
	c        int
	modo     string
	repete   int
	pausa    time.Duration
	aquece   time.Duration
	timeout  time.Duration
	inseguro bool
	proxy    string
	forcaH1  bool
	maxBody  int
	baseline bool
	verbose  bool
	saida    string
	esquema  string
	hostAlvo string
	manterAE bool
	pad      bool
}

var interrompido atomic.Bool

func main() {
	o := &opcoes{}
	flag.Var(&o.arquivos, "f", "arquivo com a requisição (HTTP cru do Burp ou comando curl); repita -f para corrida entre endpoints diferentes")
	flag.IntVar(&o.n, "n", 20, "quantidade de requisições por rodada")
	flag.IntVar(&o.c, "c", 0, "quantas disparam juntas por lote (0 = todas de uma vez)")
	flag.StringVar(&o.modo, "sync", "auto", "sincronia: auto|spa|lastbyte|gate")
	flag.IntVar(&o.repete, "repeat", 1, "quantas rodadas de corrida (janela estreita costuma exigir várias)")
	flag.DurationVar(&o.pausa, "pause", time.Second, "pausa entre rodadas")
	flag.DurationVar(&o.aquece, "warm", 100*time.Millisecond, "pausa entre preparar e disparar")
	flag.DurationVar(&o.timeout, "timeout", 15*time.Second, "timeout por requisição")
	flag.BoolVar(&o.inseguro, "k", true, "não validar certificado TLS")
	flag.StringVar(&o.proxy, "proxy", "", "proxy HTTP (só no modo gate), ex: http://127.0.0.1:8080")
	flag.BoolVar(&o.forcaH1, "http1", false, "forçar HTTP/1.1")
	flag.IntVar(&o.maxBody, "max-body", 4096, "bytes de corpo guardados por resposta")
	flag.BoolVar(&o.baseline, "baseline", false, "mandar 1 requisição sozinha antes, para saber a resposta normal")
	flag.BoolVar(&o.verbose, "v", false, "listar cada requisição")
	flag.StringVar(&o.saida, "o", "", "diretório para gravar as respostas")
	flag.StringVar(&o.esquema, "scheme", "", "forçar http|https")
	flag.StringVar(&o.hostAlvo, "host", "", "trocar o destino (ex: 127.0.0.1:8443); o cabeçalho Host original é mantido")
	flag.BoolVar(&o.pad, "pad", false, "requisição sem corpo: acrescentar 1 byte de corpo, que é o que fica retido (servidor que só despacha depois de ler o corpo)")
	flag.BoolVar(&o.manterAE, "keep-encoding", false, "manter o Accept-Encoding do arquivo (respostas comprimidas ficam ilegíveis)")
	flag.BoolVar(&jsonOut, "json", false, "emitir NDJSON em stdout além do texto")
	flag.Usage = uso
	flag.Parse()

	if len(o.arquivos) == 0 {
		uso()
		os.Exit(2)
	}
	if jsonOut {
		jsonW = bufio.NewWriter(os.Stdout)
		jsonEnc = json.NewEncoder(jsonW)
	}

	var reqs []*Req
	for _, arq := range o.arquivos {
		raw, err := os.ReadFile(arq)
		if err != nil {
			fatal(err.Error())
		}
		r, err := parseEntrada(raw)
		if err != nil {
			fatal(arq + ": não consegui ler a requisição: " + err.Error())
		}
		if o.esquema != "" {
			r.Scheme = o.esquema
		}
		if o.forcaH1 {
			r.Proto = "HTTP/1.1"
		}
		if o.pad && len(r.Body) == 0 {
			r.Body = []byte("\n")
		}
		if !o.manterAE {
			r.del("Accept-Encoding")
		}
		reqs = append(reqs, r)
	}
	hostOriginal := reqs[0].Host
	if o.hostAlvo != "" {
		for _, r := range reqs {
			r.Host = o.hostAlvo
		}
	}
	if o.n < 1 {
		o.n = 1
	}
	if o.n < len(reqs) {
		o.n = len(reqs)
	}
	if o.c < 1 || o.c > o.n {
		o.c = o.n
	}
	if o.repete < 1 {
		o.repete = 1
	}
	o.modo = escolherModo(o, reqs[0])
	if o.modo == "spa" {
		for _, r := range reqs[1:] {
			if r.Host != reqs[0].Host || r.Scheme != reqs[0].Scheme {
				fatal("o modo spa usa UMA conexão: todos os -f precisam do mesmo host e esquema " +
					"(" + reqs[0].Host + " ≠ " + r.Host + "). Use -sync lastbyte para hosts diferentes.")
			}
		}
	}

	emit("begin", evt{"v": 1, "argv": os.Args[1:], "start": time.Now().UTC().Format(time.RFC3339),
		"alvo": reqs[0].Scheme + "://" + hostOriginal + reqs[0].Path,
		"metodo": reqs[0].Method, "entradas": len(reqs), "n": o.n, "c": o.c,
		"sync": o.modo, "rodadas": o.repete})

	for i, r := range reqs {
		rot := "alvo   "
		if len(reqs) > 1 {
			rot = fmt.Sprintf("alvo %s ", string(rune('A'+i)))
		}
		pr("%s: %s\n", rot, r.resumo())
	}
	if o.hostAlvo != "" {
		pr("destino: %s (Host: %s)\n", reqs[0].addr(), hostOriginal)
	}
	pr("modo   : %s · %d requisições, %d por lote", o.modo, o.n, o.c)
	if o.repete > 1 {
		pr(", %d rodadas", o.repete)
	}
	pr("\n\n")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		interrompido.Store(true)
		fmt.Fprintln(os.Stderr, "\ninterrompido: fechando a rodada e relatando o que já veio")
	}()

	if o.baseline {
		base := *o
		base.n, base.c, base.modo, base.repete = 1, 1, "gate", 1
		b := rodarGate(reqs[:1], &base)
		if len(b) == 1 {
			pr("baseline: %s\n", linhaRes(b[0], 1))
			if p := previa(b[0].Corpo); p != "" {
				pr("          %s\n", p)
			}
			prn()
			emit("baseline", evt{"status": b[0].Status, "len": b[0].Len})
		}
	}

	inicio := time.Now()
	var todos []resultado
	rodadas := 0
	for k := 1; k <= o.repete && !interrompido.Load(); k++ {
		res := rodarUmaVez(reqs, o)
		for i := range res {
			res[i].Rodada = k
		}
		todos = append(todos, res...)
		rodadas++
		if o.repete > 1 {
			pr("rodada %d/%d: %s\n", k, o.repete, resumoRodada(res))
		}
		if k < o.repete && !interrompido.Load() {
			time.Sleep(o.pausa)
		}
	}
	dur := time.Since(inicio)
	if o.repete > 1 {
		prn()
	}

	relatorio(todos, o, reqs, dur, rodadas)
	if o.saida != "" {
		gravar(todos, o)
	}
	emit("end", evt{"ok": !interrompido.Load(), "count": jsonCount(),
		"n": len(todos), "rodadas": rodadas, "dur_ms": dur.Milliseconds()})
	if jsonW != nil {
		jsonW.Flush()
	}
}

func rodarUmaVez(reqs []*Req, o *opcoes) []resultado {
	switch o.modo {
	case "spa":
		return rodarSPA(reqs, o)
	case "lastbyte":
		return rodarLastByte(reqs, o)
	default:
		return rodarGate(reqs, o)
	}
}

func escolherModo(o *opcoes, r *Req) string {
	switch o.modo {
	case "spa", "lastbyte", "gate":
		return o.modo
	}
	if o.proxy != "" {
		return "gate"
	}
	if o.forcaH1 || r.Scheme != "https" {
		return "lastbyte"
	}
	if strings.HasPrefix(r.Proto, "HTTP/2") {
		return "spa"
	}
	return "lastbyte"
}

type grupo struct {
	fonte  int
	status int
	tam    int
	erro   string
	n      int
	idx    []string
	corpo  []byte
}

func agrupar(res []resultado) ([]*grupo, map[string]*grupo) {
	gs := map[string]*grupo{}
	var ordem []*grupo
	for _, x := range res {
		k := fmt.Sprintf("%d|%d|%x", x.Fonte, x.Status, sha1.Sum(x.Corpo))
		if x.Erro != "" {
			k = fmt.Sprintf("%d|erro|%s", x.Fonte, x.Erro)
		}
		g := gs[k]
		if g == nil {
			g = &grupo{fonte: x.Fonte, status: x.Status, tam: x.Len, erro: x.Erro, corpo: x.Corpo}
			gs[k] = g
			ordem = append(ordem, g)
		}
		g.n++
		if len(g.idx) < 12 {
			r := ""
			if x.Rodada > 1 {
				r = fmt.Sprintf("r%d:", x.Rodada)
			}
			g.idx = append(g.idx, r+strconv.Itoa(x.N))
		}
	}
	sort.SliceStable(ordem, func(i, j int) bool {
		if ordem[i].fonte != ordem[j].fonte {
			return ordem[i].fonte < ordem[j].fonte
		}
		return ordem[i].n > ordem[j].n
	})
	return ordem, gs
}

func resumoRodada(res []resultado) string {
	cont := map[int]int{}
	erros := 0
	var pmin, pmax time.Duration
	pmin = time.Hour
	for _, x := range res {
		if x.Erro != "" {
			erros++
			continue
		}
		cont[x.Status]++
		if x.Espera > 0 {
			if x.Espera < pmin {
				pmin = x.Espera
			}
			if x.Espera > pmax {
				pmax = x.Espera
			}
		}
	}
	var chaves []int
	for k := range cont {
		chaves = append(chaves, k)
	}
	sort.Ints(chaves)
	var p []string
	for _, k := range chaves {
		p = append(p, fmt.Sprintf("%d×%d", k, cont[k]))
	}
	if erros > 0 {
		p = append(p, fmt.Sprintf("erro×%d", erros))
	}
	s := strings.Join(p, " · ")
	if pmin < time.Hour {
		s += fmt.Sprintf("  (dispersão %.1f ms)", ms(pmax-pmin))
	}
	return s
}

func relatorio(res []resultado, o *opcoes, reqs []*Req, dur time.Duration, rodadas int) {
	if len(res) == 0 {
		prn("nenhuma requisição chegou a ser enviada.")
		return
	}
	if o.verbose {
		for _, x := range res {
			pr("  %s\n", linhaRes(x, len(reqs)))
		}
		prn()
	}
	for _, x := range res {
		emit("resposta", evt{"n": x.N, "rodada": x.Rodada, "fonte": x.Fonte,
			"status": x.Status, "len": x.Len, "ms": float64(x.Espera.Microseconds()) / 1000,
			"erro": x.Erro})
	}

	ordem, _ := agrupar(res)
	prn("respostas")
	for _, g := range ordem {
		tag := ""
		if len(reqs) > 1 {
			tag = string(rune('A'+g.fonte)) + " "
		}
		rot := fmt.Sprintf("%s%d  %d bytes", tag, g.status, g.tam)
		if g.erro != "" {
			rot = tag + "erro: " + g.erro
		}
		pr("  %-40s ×%-4d  #%s\n", rot, g.n, listaIdx(g.idx, g.n))
		if p := previa(g.corpo); p != "" {
			pr("  %s\n", p)
		}
		emit("grupo", evt{"fonte": g.fonte, "status": g.status, "len": g.tam, "n": g.n})
	}

	erros, antes := 0, 0
	rmin := map[int]time.Duration{}
	rmax := map[int]time.Duration{}
	for _, x := range res {
		if x.Erro != "" {
			erros++
			continue
		}
		if x.Espera < 0 {
			antes++
			continue
		}
		if x.Espera > 0 {
			if v, ok := rmin[x.Rodada]; !ok || x.Espera < v {
				rmin[x.Rodada] = x.Espera
			}
			if x.Espera > rmax[x.Rodada] {
				rmax[x.Rodada] = x.Espera
			}
		}
	}
	if len(rmin) > 0 {
		var dmin, dmax time.Duration = time.Hour, 0
		for k, lo := range rmin {
			d := rmax[k] - lo
			if d < dmin {
				dmin = d
			}
			if d > dmax {
				dmax = d
			}
		}
		if len(rmin) == 1 {
			for k, lo := range rmin {
				pr("\njanela : primeira resposta em %.1f ms, última em %.1f ms (dispersão %.1f ms)\n",
					ms(lo), ms(rmax[k]), ms(dmax))
			}
		} else {
			pr("\njanela : dispersão dentro da rodada entre %.1f e %.1f ms\n", ms(dmin), ms(dmax))
		}
	}
	pr("tempo  : %.2f s em %d rodada(s)\n", dur.Seconds(), rodadas)

	if antes > 0 {
		pr("\nSINCRONIA FALHOU: %d de %d respostas chegaram ANTES do disparo — o servidor\n"+
			"         não esperou o quadro retido (típico de requisição sem corpo em Go/Node).\n"+
			"         A corrida NÃO aconteceu. Tente -pad (1 byte de corpo para reter) ou\n"+
			"         -sync lastbyte, onde o que fica retido é o fim do cabeçalho.\n", antes, len(res))
		emit("finding", evt{"ftype": "sincronia-falhou", "sev": "info",
			"title": "sincronia da corrida falhou", "antes": antes, "n": len(res)})
	}

	melhor, ondeMelhor, total := 0, 0, 0
	porRodada := map[int]int{}
	for _, x := range res {
		if x.Status >= 200 && x.Status < 300 {
			porRodada[x.Rodada]++
			total++
		}
	}
	for k, v := range porRodada {
		if v > melhor || (v == melhor && k < ondeMelhor) {
			melhor, ondeMelhor = v, k
		}
	}
	mutante := false
	for _, r := range reqs {
		if r.Method != "GET" && r.Method != "HEAD" && r.Method != "OPTIONS" {
			mutante = true
		}
	}
	porRodadaN := o.n
	prn()
	switch {
	case melhor > 1 && mutante:
		pr("SINAL  : %d de %d requisições foram aceitas na mesma rodada. Se o efeito\n"+
			"         devia acontecer UMA vez, confirme no estado — saldo, contador,\n"+
			"         e-mail, registro no banco — e não no código de status.\n",
			melhor, porRodadaN)
		if rodadas > 1 {
			pr("         (melhor rodada: %d; %d aceitas somando as %d rodadas)\n",
				ondeMelhor, total, rodadas)
		}
		emit("finding", evt{"ftype": "toctou-possivel", "sev": "info",
			"title": "possível TOCTOU: múltiplas requisições aceitas na mesma rodada",
			"aceitas": melhor, "n": porRodadaN, "rodada": ondeMelhor,
			"nota": "confirmar no efeito, não no status"})
	case melhor == 1 && mutante:
		pr("sem sinal: 1 aceita por rodada — o endpoint parece serializar essa operação.\n")
		if rodadas == 1 {
			prn("         Janela estreita costuma exigir insistência: -repeat 10 (e -sync spa).")
		}
	case total == 0:
		prn("sem sinal: nenhuma requisição foi aceita — revise token, corpo e caminho\n" +
			"         (rode com -baseline para ver a resposta normal).")
	default:
		pr("%d requisições aceitas.\n", total)
	}
	if erros > 0 {
		pr("%d requisições falharam antes de responder.\n", erros)
	}
	if interrompido.Load() {
		prn("execução interrompida pelo usuário.")
	}
}

func previa(b []byte) string {
	s := strings.TrimSpace(string(b))
	if s == "" {
		return ""
	}
	s = strings.Join(strings.Fields(s), " ")
	for _, r := range s {
		if r < 32 && r != '\t' {
			return "  (corpo binário)"
		}
	}
	if len(s) > 96 {
		s = s[:96] + "…"
	}
	return "  " + s
}

func listaIdx(idx []string, total int) string {
	s := strings.Join(idx, ",")
	if total > len(idx) {
		s += ",…"
	}
	return s
}

func linhaRes(x resultado, fontes int) string {
	tag := ""
	if fontes > 1 {
		tag = string(rune('A'+x.Fonte)) + " "
	}
	if x.Erro != "" {
		return fmt.Sprintf("%s#%-3d erro: %s", tag, x.N, x.Erro)
	}
	return fmt.Sprintf("%s#%-3d %d  %6d bytes  %7.2f ms", tag, x.N, x.Status, x.Len, ms(x.Espera))
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func gravar(res []resultado, o *opcoes) {
	if err := os.MkdirAll(o.saida, 0o755); err != nil {
		aviso("não gravei as respostas: " + err.Error())
		return
	}
	for _, x := range res {
		var b strings.Builder
		if x.Erro != "" {
			fmt.Fprintf(&b, "erro: %s\n", x.Erro)
		} else {
			fmt.Fprintf(&b, "HTTP %d (%d bytes, %.2f ms)\n", x.Status, x.Len, ms(x.Espera))
			var ks []string
			for k := range x.Cabec {
				ks = append(ks, k)
			}
			sort.Strings(ks)
			for _, k := range ks {
				for _, v := range x.Cabec[k] {
					fmt.Fprintf(&b, "%s: %s\n", k, v)
				}
			}
			b.WriteString("\n")
			b.Write(x.Corpo)
		}
		nome := fmt.Sprintf("req-%03d.txt", x.N)
		if o.repete > 1 {
			nome = fmt.Sprintf("r%02d-req-%03d.txt", x.Rodada, x.N)
		}
		if err := os.WriteFile(filepath.Join(o.saida, nome), []byte(b.String()), 0o644); err != nil {
			aviso(err.Error())
			return
		}
	}
	pr("respostas em %s/\n", o.saida)
}

func subst(s string, n int) string {
	if !strings.Contains(s, "{{") {
		return s
	}
	s = strings.ReplaceAll(s, "{{n}}", fmt.Sprint(n))
	for strings.Contains(s, "{{rand}}") {
		s = strings.Replace(s, "{{rand}}", aleatorio(8), 1)
	}
	for strings.Contains(s, "{{uuid}}") {
		h := aleatorio(16)
		s = strings.Replace(s, "{{uuid}}",
			h[0:8]+"-"+h[8:12]+"-"+h[12:16]+"-"+h[16:20]+"-"+h[20:32], 1)
	}
	return s
}

func corpoDe(r *Req, o *opcoes, n int) []byte {
	if len(r.Body) == 0 {
		return nil
	}
	return []byte(subst(string(r.Body), n))
}

func aleatorio(nbytes int) string {
	b := make([]byte, nbytes)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func base64Padrao(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func pr(format string, a ...any) {
	if jsonOut {
		return
	}
	fmt.Printf(format, a...)
}

func prn(a ...any) {
	if jsonOut {
		return
	}
	fmt.Println(a...)
}

func aviso(m string) {
	fmt.Fprintf(os.Stderr, "aviso: %s\n", m)
	emit("log", evt{"nivel": "warn", "msg": m})
}

func fatal(m string) {
	fmt.Fprintf(os.Stderr, "erro: %s\n", m)
	emit("log", evt{"nivel": "error", "msg": m})
	if jsonW != nil {
		jsonW.Flush()
	}
	os.Exit(1)
}

func uso() {
	fmt.Fprintf(os.Stderr, `racer — dispara a mesma requisição N vezes ao mesmo tempo, para procurar TOCTOU.

uso:
  racer -f pedido.txt -n 30
  racer -f pedido.txt -n 30 -repeat 10           janela estreita: insiste
  racer -f a.txt -f b.txt -n 20                  corrida entre endpoints diferentes
  racer -f copiado-como-curl.sh -n 50 -sync spa -v
  racer -f pedido.txt -n 20 -sync lastbyte -o respostas/
  racer -f pedido.txt -n 20 -proxy http://127.0.0.1:8080   (modo gate, passa pelo Burp)

entrada: requisição HTTP crua (Burp) ou comando curl. Detecção automática.
marcadores no arquivo: {{n}} índice, {{rand}} hex aleatório, {{uuid}}.

flags:
`)
	flag.PrintDefaults()
}
