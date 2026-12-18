package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const toolName = "ncdetect"

const uso = `ncdetect — acha listener de nc (porta esperando conexão) SEM se conectar

Uso: ncdetect [opções] <alvo>

  <alvo>         IPv4 ou hostname (só IPv4)
  -p PORTAS      "-" = todas as 65535 (padrão); "4444,9001"; "1-10000"
  --rate N       SYNs por segundo (padrão 800)
  -t DURAÇÃO     espera pelas respostas depois de cada passada (padrão 2s)
  --retries N    passadas extras nas portas que não responderam (padrão 1)
  -json          eventos NDJSON em stdout (contrato do motor, EVENTOS.md):
                 begin, port (state open), finding, end
  -h             esta ajuda

Como funciona:
  Só manda SYN (pacote cru, igual ao nmap -sS) e responde RST ao SYN-ACK. A
  conexão nunca se completa, então um "nc -l" que aceita uma conexão só continua
  esperando. Precisa de root ou CAP_NET_RAW.

Achados (finding):
  nc-listener-provavel  med  porta aberta numa porta clássica de listener
                             (4444, 9001, 1337, 31337...)
  nc-listener-possivel  low  porta aberta sem serviço conhecido naquela porta
  Sem conectar não há banner: é suspeita, não prova. Confirmar (nc -nv alvo
  porta) CONSOME o listener se ele for um nc sem -k.

Exemplos:
  ncdetect 172.20.2.67
  ncdetect -p 1-10000 --rate 2000 172.20.2.67
  ncdetect -p 4444,9001 -json 172.20.2.67 | jq -c .
`

type ev map[string]any

var (
	jsonOut   bool
	jsonMu    sync.Mutex
	jsonEnc   = json.NewEncoder(os.Stdout)
	jsonN     int
	jsonStart time.Time
	jsonEnded bool
)

func emit(kind string, f ev) {
	if !jsonOut {
		return
	}
	jsonMu.Lock()
	defer jsonMu.Unlock()
	if jsonEnded {
		return
	}
	f["kind"] = kind
	f["tool"] = toolName
	if kind == "end" {
		f["count"] = jsonN
		jsonEnded = true
	} else if kind != "begin" && kind != "log" {
		jsonN++
	}
	_ = jsonEnc.Encode(f)
}

func terminar(ok bool, err string) {
	f := ev{"ok": ok, "dur_ms": time.Since(jsonStart).Milliseconds()}
	if err != "" {
		f["err"] = err
	}
	emit("end", f)
}

func texto(format string, a ...any) {
	if jsonOut {
		fmt.Fprintf(os.Stderr, format, a...)
		return
	}
	fmt.Printf(format, a...)
}

func falhar(msg string) {
	fmt.Fprintln(os.Stderr, "ncdetect:", msg)
	terminar(false, msg)
	os.Exit(1)
}

type opcoes struct {
	alvo    string
	portas  []int
	rate    int
	espera  time.Duration
	retries int
}

func lerOpcoes(args []string) (opcoes, error) {
	o := opcoes{rate: 800, espera: 2 * time.Second, retries: 1}
	spec := "-"
	valor := func(i *int, nome string) (string, error) {
		if *i+1 >= len(args) {
			return "", fmt.Errorf("%s pede um valor", nome)
		}
		*i++
		return args[*i], nil
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		var err error
		switch {
		case a == "-json" || a == "--json":
			jsonOut = true
		case a == "-p":
			spec, err = valor(&i, a)
		case strings.HasPrefix(a, "-p") && len(a) > 2 && !strings.HasPrefix(a, "--"):
			spec = a[2:]
		case a == "--rate" || a == "--min-rate":
			var v string
			if v, err = valor(&i, a); err == nil {
				o.rate, err = strconv.Atoi(v)
			}
		case a == "-t":
			var v string
			if v, err = valor(&i, a); err == nil {
				o.espera, err = time.ParseDuration(v)
			}
		case a == "--retries" || a == "--max-retries":
			var v string
			if v, err = valor(&i, a); err == nil {
				o.retries, err = strconv.Atoi(v)
			}
		case strings.HasPrefix(a, "-"):
			return o, fmt.Errorf("opção desconhecida: %s", a)
		default:
			if o.alvo != "" {
				return o, fmt.Errorf("um alvo só (recebi %q e %q)", o.alvo, a)
			}
			o.alvo = a
		}
		if err != nil {
			return o, fmt.Errorf("%s: %v", a, err)
		}
	}
	if o.alvo == "" {
		return o, fmt.Errorf("falta o alvo")
	}
	if o.rate < 1 || o.rate > 20000 {
		return o, fmt.Errorf("--rate entre 1 e 20000")
	}
	if o.retries < 0 || o.espera <= 0 {
		return o, fmt.Errorf("--retries >= 0 e -t > 0")
	}
	var err error
	if o.portas, err = lerPortas(spec); err != nil {
		return o, err
	}
	return o, nil
}

func lerPortas(spec string) ([]int, error) {
	vistas := map[int]bool{}
	var out []int
	add := func(p int) {
		if !vistas[p] {
			vistas[p] = true
			out = append(out, p)
		}
	}
	if spec == "-" || spec == "all" {
		spec = "1-65535"
	}
	for _, parte := range strings.Split(spec, ",") {
		parte = strings.TrimSpace(parte)
		if parte == "" {
			continue
		}
		lo, hi, intervalo := strings.Cut(parte, "-")
		if !intervalo {
			hi = lo
		}
		a, err1 := strconv.Atoi(lo)
		b, err2 := strconv.Atoi(hi)
		if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
			return nil, fmt.Errorf("portas inválidas: %q", parte)
		}
		for p := a; p <= b; p++ {
			add(p)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("nenhuma porta em %q", spec)
	}
	return out, nil
}

func resolver(alvo string) (net.IP, error) {
	if ip := net.ParseIP(alvo); ip != nil {
		if ip.To4() == nil {
			return nil, fmt.Errorf("só IPv4 (recebi %s)", alvo)
		}
		return ip.To4(), nil
	}
	ips, err := net.LookupIP(alvo)
	if err != nil {
		return nil, fmt.Errorf("não resolvi %s: %v", alvo, err)
	}
	for _, ip := range ips {
		if ip.To4() != nil {
			return ip.To4(), nil
		}
	}
	return nil, fmt.Errorf("%s não tem IPv4", alvo)
}

func main() {
	args := os.Args[1:]
	for _, a := range args {
		if a == "-h" || a == "--help" || a == "-help" {
			fmt.Print(uso)
			return
		}
	}
	o, err := lerOpcoes(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ncdetect: %v\n\n%s", err, uso)
		os.Exit(2)
	}
	jsonStart = time.Now()
	emit("begin", ev{"v": 1, "argv": args, "start": jsonStart.UTC().Format(time.RFC3339)})

	destino, err := resolver(o.alvo)
	if err != nil {
		falhar(err.Error())
	}
	sondadas := make(map[int]bool, len(o.portas))
	for _, p := range o.portas {
		sondadas[p] = true
	}
	s, err := novaSonda(destino, o.rate)
	if err != nil {
		falhar(err.Error())
	}
	defer s.fechar()

	parar := make(chan struct{})
	sinal := make(chan os.Signal, 1)
	signal.Notify(sinal, os.Interrupt, syscall.SIGTERM)
	var interrompido atomic.Bool
	go func() {
		<-sinal
		interrompido.Store(true)
		close(parar)
	}()

	texto("ncdetect %s — só SYN, sem completar conexão (%d portas, %d/s)\n", destino, len(o.portas), o.rate)
	texto("%-7s %-8s %-5s %-7s %s\n", "PORTA", "ESTADO", "TTL", "JANELA", "PARECER")

	var mu sync.Mutex
	respondeu := map[int]bool{}
	var abertas []resposta
	coletado := make(chan struct{})
	go func() {
		defer close(coletado)
		for r := range s.respostas {
			mu.Lock()
			respondeu[r.porta] = true
			if r.aberta {
				abertas = append(abertas, r)
			}
			mu.Unlock()
			if r.aberta {
				relatar(destino.String(), r)
			}
		}
	}()
	fimOuvir := make(chan struct{})
	go s.ouvir(sondadas, fimOuvir)

	pendentes := o.portas
	for passada := 0; passada <= o.retries && len(pendentes) > 0; passada++ {
		s.varrer(pendentes, parar)
		select {
		case <-parar:
		case <-time.After(o.espera):
		}
		if interrompido.Load() {
			break
		}
		mu.Lock()
		var faltam []int
		for _, p := range pendentes {
			if !respondeu[p] {
				faltam = append(faltam, p)
			}
		}
		mu.Unlock()
		pendentes = faltam
	}
	close(fimOuvir)
	<-coletado

	sort.Slice(abertas, func(i, j int) bool { return abertas[i].porta < abertas[j].porta })
	var lista, suspeitas []string
	for _, r := range abertas {
		lista = append(lista, strconv.Itoa(r.porta))
		if c := classificar(r); c.nivel != "servico" {
			suspeitas = append(suspeitas, strconv.Itoa(r.porta))
		}
	}
	texto("# abertas: %s\n", strings.Join(lista, ","))
	texto("# suspeitas de nc: %s\n", strings.Join(suspeitas, ","))
	texto("# sem resposta (filtradas): %d\n", len(pendentes))
	if interrompido.Load() {
		terminar(false, "interrompido")
		os.Exit(130)
	}
	terminar(true, "")
}

func relatar(host string, r resposta) {
	c := classificar(r)
	porta := ev{"host": host, "port": r.porta, "proto": "tcp", "state": "open"}
	if c.servico != "" {
		porta["service"] = c.servico
	}
	emit("port", porta)
	texto("%-7d %-8s %-5d %-7d %s\n", r.porta, "aberta", r.ttl, r.janela, c.parecer)
	if c.nivel == "servico" {
		return
	}
	ftype, sev, titulo := "nc-listener-possivel", "low", "Possível listener nc em "
	if c.nivel == "provavel" {
		ftype, sev, titulo = "nc-listener-provavel", "med", "Provável listener nc em "
	}
	alvo := net.JoinHostPort(host, strconv.Itoa(r.porta))
	emit("finding", ev{
		"ftype": ftype, "sev": sev, "title": titulo + alvo,
		"host": host, "port": r.porta, "alvo": alvo,
		"detail": fmt.Sprintf("A porta %d/tcp de %s respondeu SYN-ACK: há um processo escutando. Motivo da suspeita: %s. "+
			"TTL %d (%s), janela %d. Nenhuma conexão foi completada — o SYN-ACK recebeu RST na hora, então um "+
			"\"nc -l\" que aceita uma conexão só continua esperando. Sem conexão não há banner: isto é indício, "+
			"não prova. Confirmar com o comando sugerido CONSOME o listener se for um nc sem -k: use quando for "+
			"para usar a shell.", r.porta, host, c.motivo, r.ttl, soPeloTTL(r.ttl), r.janela),
		"cmds": []string{fmt.Sprintf("nc -nv %s %d", host, r.porta)},
	})
}
