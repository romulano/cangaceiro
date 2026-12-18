package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type ev map[string]any

var (
	jsonOut   bool
	jsonBegun bool
	jsonMu    sync.Mutex
	jsonW     *bufio.Writer
	jsonEnc   *json.Encoder
	jsonN     int
	jsonStart time.Time
)

func emit(kind string, fields ev) {
	if !jsonOut {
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

func emitBegin(argv []string) {
	if !jsonOut {
		return
	}
	jsonW = bufio.NewWriter(os.Stdout)
	jsonEnc = json.NewEncoder(jsonW)
	jsonStart = time.Now()
	if argv == nil {
		argv = []string{}
	}
	emit("begin", ev{"v": 1, "argv": argv, "start": jsonStart.UTC().Format(time.RFC3339)})
	jsonBegun = true
}

func emitEnd(ok bool, errMsg string) {
	if !jsonOut || !jsonBegun {
		return
	}
	jsonMu.Lock()
	n := jsonN
	jsonMu.Unlock()
	f := ev{"ok": ok, "count": n, "dur_ms": time.Since(jsonStart).Milliseconds()}
	if errMsg != "" {
		f["err"] = errMsg
	}
	emit("end", f)
	jsonBegun = false
}

func diga(f string, a ...any) {
	if jsonOut {
		return
	}
	fmt.Printf(f+"\n", a...)
}

func aviso(f string, a ...any) { fmt.Fprintf(os.Stderr, "[*] "+f+"\n", a...) }

func fatal(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "%s: %s\n", toolName, fmt.Sprintf(f, a...))
	emitEnd(false, fmt.Sprintf(f, a...))
	os.Exit(1)
}

type veredito int

const (
	vRecusado veredito = iota
	vAceito
	vIndefinido
	vBloqueado
)

type protocolo interface {
	Preparar(ctx context.Context) (string, error)
	Tentar(ctx context.Context, usuario, senha string) (veredito, string, error)
}

type comum struct {
	alvo          string
	porta         int
	usuario       string
	listaUsuarios string
	senha         string
	senhaVazia    bool
	listaSenhas   string
	max           int
	threads       int
	rate          float64
	timeout       time.Duration
	continuar     bool
	spray         bool
	porUsuario    bool
	saida         string
	verbose       bool
	jsonOut       bool
}

func (o *comum) validar() {
	if o.threads < 1 {
		o.threads = 1
	}
	if o.rate < 0 {
		fatal("-rate não pode ser negativo")
	}
	if o.timeout <= 0 {
		o.timeout = 10 * time.Second
	}
}

type tentativa struct{ usuario, senha string }

type motor struct {
	o    *comum
	p    protocolo
	stop context.CancelFunc

	servico  string
	ftype    string
	repetir  func(t tentativa) string
	aoAcerto func(ctx context.Context, t tentativa)

	inicio time.Time
	conf   sync.Mutex

	mu       sync.Mutex
	achados  []tentativa
	ultimoEr string

	feitas    int64
	respostas int64
	erros     int64
	instavel  int64
	travou    int64
	saida     *os.File
	tokens    <-chan time.Time
}

const usuarioSonda = "zz-sonda-brute-9x2"

func senhaImpossivel(n int) string {
	return fmt.Sprintf("bC!%dq9x4Zt7wv-naoexiste", n)
}

func gerar(ctx context.Context, usuarios, senhas []string, spray bool, out chan<- tentativa) {
	defer close(out)
	manda := func(t tentativa) bool {
		select {
		case out <- t:
			return true
		case <-ctx.Done():
			return false
		}
	}
	vistas := map[tentativa]bool{}
	novo := func(t tentativa) bool {
		if vistas[t] {
			return false
		}
		if len(vistas) < 1<<20 {
			vistas[t] = true
		}
		return true
	}
	for _, u := range usuarios {
		for _, s := range derivadasDe(u) {
			if t := (tentativa{u, s}); novo(t) && !manda(t) {
				return
			}
		}
	}
	for _, s := range senhasSemente {
		for _, u := range usuarios {
			if t := (tentativa{u, s}); novo(t) && !manda(t) {
				return
			}
		}
	}
	if spray {
		for _, s := range senhas {
			for _, u := range usuarios {
				if t := (tentativa{u, s}); novo(t) && !manda(t) {
					return
				}
			}
		}
		return
	}
	for _, u := range usuarios {
		for _, s := range senhas {
			if t := (tentativa{u, s}); novo(t) && !manda(t) {
				return
			}
		}
	}
}

func (m *motor) estimarRitmo(ctx context.Context, total, faseInicial int) {
	const amostras = 2
	inicio := time.Now()
	ok := 0
	for i := 0; i < amostras; i++ {
		if _, _, err := m.p.Tentar(ctx, usuarioSonda, senhaImpossivel(100+i)); err == nil {
			ok++
		}
	}
	if ok == 0 || total <= 0 {
		return
	}
	lat := time.Since(inicio) / time.Duration(ok)
	if lat <= 0 {
		return
	}
	porSeg := float64(m.o.threads) * float64(time.Second) / float64(lat)
	if m.o.rate > 0 && m.o.rate < porSeg {
		porSeg = m.o.rate
	}
	eta := time.Duration(float64(total)/porSeg) * time.Second
	etaFase := time.Duration(float64(faseInicial)/porSeg) * time.Second
	diga("[*] ritmo medido: %.1f tentativa/s com -t %d (%d ms por tentativa)", porSeg, m.o.threads, lat.Milliseconds())
	if eta < 30*time.Minute {
		diga("[*] a fila inteira (%d tentativas) cabe em ~%s", total, eta.Round(time.Second))
		return
	}
	aviso("a fila inteira (%d tentativas) levaria ~%s neste ritmo — o serviço atrasa login falho de propósito", total, eta.Round(time.Minute))
	aviso("as senhas mais prováveis (derivadas + %d sementes = %d tentativas) saem em ~%s; para o resto caber: -l <usuario>, -max 500, ou -t maior se o alvo aguentar",
		len(senhasSemente), faseInicial, etaFase.Round(time.Second))
	emit("log", ev{"lvl": "warn", "msg": fmt.Sprintf("ritmo %.1f/s: fila de %d levaria %s", porSeg, total, eta.Round(time.Minute))})
}

func (m *motor) rodar(ctx context.Context, usuarios, senhas []string, total int) {
	fila := make(chan tentativa, m.o.threads*4)
	go gerar(ctx, usuarios, senhas, m.o.spray, fila)

	var wg sync.WaitGroup
	for i := 0; i < m.o.threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range fila {
				select {
				case <-ctx.Done():
					return
				default:
				}
				if m.tokens != nil {
					select {
					case <-m.tokens:
					case <-ctx.Done():
						return
					}
				}
				v, detalhe, err := m.p.Tentar(ctx, t.usuario, t.senha)
				atomic.AddInt64(&m.feitas, 1)
				if err != nil && v == vIndefinido {
					atomic.AddInt64(&m.erros, 1)
					m.mu.Lock()
					m.ultimoEr = err.Error()
					m.mu.Unlock()
					continue
				}
				atomic.AddInt64(&m.respostas, 1)
				if m.o.verbose {
					aviso("%s : %s → %s", t.usuario, mostrarSenha(t.senha), detalhe)
				}
				switch v {
				case vBloqueado:
					atomic.AddInt64(&m.travou, 1)
					aviso("PARANDO: o serviço respondeu bloqueio (%s). Continuar travaria as contas — refaça com -t 1 -rate 0.2, ou espere a janela de lockout", detalhe)
					emit("log", ev{"lvl": "warn", "msg": "bloqueio detectado: " + detalhe})
					emit("finding", ev{
						"ftype": "auth-lockout", "sev": "info",
						"title":  "o serviço bloqueia por tentativas",
						"detail": "resposta do alvo: " + detalhe + ". O ataque foi interrompido para não travar contas.",
						"host":   m.o.alvo, "port": m.o.porta,
					})
					m.stop()
					return
				case vAceito:
					if ok, porque := m.confirmar(ctx, t); !ok {
						aviso("candidato descartado (%s : %s) — %s", t.usuario, mostrarSenha(t.senha), porque)
						if atomic.LoadInt64(&m.instavel) >= 3 {
							aviso("três candidatos derrubados pelo controle negativo: este serviço aceita qualquer credencial (honeypot, ou autenticação desligada). Nada aqui é credencial válida")
							emit("log", ev{"lvl": "warn", "msg": "serviço aceita qualquer credencial; brute abortado"})
							m.stop()
							return
						}
						continue
					}
					m.acertou(ctx, t, detalhe)
					if !m.o.continuar {
						m.stop()
						return
					}
				}
			}
		}()
	}
	pronto := make(chan struct{})
	go m.progresso(ctx, pronto, total)
	wg.Wait()
	close(pronto)
}

func (m *motor) confirmar(ctx context.Context, t tentativa) (bool, string) {
	m.conf.Lock()
	defer m.conf.Unlock()

	v, det, err := m.p.Tentar(ctx, t.usuario, t.senha)
	if err != nil && v == vIndefinido {
		return false, "não reproduziu: " + err.Error()
	}
	if v != vAceito {
		return false, "não reproduziu na segunda tentativa (" + det + ")"
	}
	n := int(atomic.LoadInt64(&m.instavel)) + 7
	if v2, _, err := m.p.Tentar(ctx, t.usuario, senhaImpossivel(n)); err == nil && v2 == vAceito {
		atomic.AddInt64(&m.instavel, 1)
		return false, "o serviço aceitou também uma senha aleatória"
	}
	return true, ""
}

func (m *motor) acertou(ctx context.Context, t tentativa, detalhe string) {
	m.mu.Lock()
	for _, a := range m.achados {
		if a == t {
			m.mu.Unlock()
			return
		}
	}
	m.achados = append(m.achados, t)
	m.mu.Unlock()

	if !jsonOut {
		fmt.Printf("[+] VALIDO  %s : %s\n", t.usuario, mostrarSenha(t.senha))
		if detalhe != "" {
			fmt.Printf("    %s\n", detalhe)
		}
	}
	if m.saida != nil {
		fmt.Fprintf(m.saida, "%s:%s\n", t.usuario, t.senha)
	}
	alvo := fmt.Sprintf("%s:%d", m.o.alvo, m.o.porta)
	emit("cred", ev{
		"user": t.usuario, "secret": t.senha, "type": "password",
		"service": m.servico, "target": alvo, "valid": true,
	})
	cmds := []string{}
	if m.repetir != nil {
		cmds = append(cmds, m.repetir(t))
	}
	emit("finding", ev{
		"ftype": m.ftype, "sev": "crit",
		"title":  "credencial de " + strings.ToUpper(m.servico) + " adivinhada por brute force",
		"detail": fmt.Sprintf("%s : %s em %s — %s (confirmado por repetição e controle negativo)", t.usuario, t.senha, alvo, detalhe),
		"host":   m.o.alvo, "port": m.o.porta,
		"alvo": t.usuario,
		"cmds": cmds,
	})
	if m.aoAcerto != nil {
		m.aoAcerto(ctx, t)
	}
}

func mostrarSenha(s string) string {
	if s == "" {
		return "<vazia>"
	}
	return s
}

func (m *motor) progresso(ctx context.Context, pronto <-chan struct{}, total int) {
	tick := time.NewTicker(3 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			f := atomic.LoadInt64(&m.feitas)
			seg := time.Since(m.inicio).Seconds()
			if seg <= 0 {
				continue
			}
			resto := ""
			if total > 0 && f > 0 && int(f) < total {
				falta := time.Duration(float64(total-int(f))/(float64(f)/seg)) * time.Second
				resto = fmt.Sprintf(", ~%s restantes", falta.Round(time.Second))
			}
			aviso("%d/%d tentativas (%.0f/s%s), %d erros de rede", f, total, float64(f)/seg, resto, atomic.LoadInt64(&m.erros))
		case <-pronto:
			return
		case <-ctx.Done():
			return
		}
	}
}

func (m *motor) fim() (bool, string) {
	if m.respostas > 0 || m.erros == 0 {
		return true, ""
	}
	m.mu.Lock()
	ultimo := m.ultimoEr
	m.mu.Unlock()
	return false, fmt.Sprintf("nenhuma resposta do alvo em %d tentativa(s): %s", m.erros, ultimo)
}

func (m *motor) encerrar() int {
	ok, errMsg := m.fim()
	n := len(m.achados)
	if n == 0 {
		diga("[-] nenhuma credencial válida em %d tentativas (%s)", m.feitas, time.Since(m.inicio).Round(time.Second))
		if errMsg == "" && atomic.LoadInt64(&m.travou) == 0 {
			aviso("lembrete do playbook: brute force é último recurso. Sem acerto nas listas comuns, o vetor provavelmente é outro (credencial vazada em .env/backup/git, ou outro serviço)")
		}
	} else {
		diga("[+] %d credencial(is) válida(s) em %d tentativas (%s)", n, m.feitas, time.Since(m.inicio).Round(time.Second))
	}
	emitEnd(ok, errMsg)
	if n > 0 {
		return 0
	}
	return 1
}

func (m *motor) abrirSaida() {
	if m.o.saida == "" {
		return
	}
	fh, err := os.OpenFile(m.o.saida, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		fatal("-o %s: %v", m.o.saida, err)
	}
	m.saida = fh
}

func escolherUsuarios(o *comum, comuns []string) ([]string, string) {
	switch {
	case o.usuario != "":
		return []string{o.usuario}, "-l"
	case o.listaUsuarios != "":
		l, err := lerLista(o.listaUsuarios, 0)
		if err != nil {
			fatal("-L %s: %v", o.listaUsuarios, err)
		}
		if len(l) == 0 {
			fatal("-L %s: lista vazia", o.listaUsuarios)
		}
		return l, "-L " + o.listaUsuarios
	}
	return comuns, "lista embutida de usuários comuns deste serviço"
}

func carregarSenhas(o *comum) ([]string, string) {
	if o.senha != "" || o.senhaVazia {
		return []string{o.senha}, "-p"
	}
	caminho := o.listaSenhas
	if caminho == "" || caminho == "rock" || caminho == "rockyou" {
		caminho = caminhoRockyou()
		if caminho == "" {
			fatal("não achei a rockyou (procurei em $SECLISTS, ./seclists, /usr/share/seclists e /usr/share/wordlists) — passe -P <arquivo> ou -p <senha>")
		}
	}
	l, err := lerLista(caminho, o.max)
	if err != nil {
		fatal("-P %s: %v", caminho, err)
	}
	if len(l) == 0 {
		fatal("-P %s: wordlist vazia", caminho)
	}
	nome := caminho
	if o.max > 0 {
		nome = fmt.Sprintf("%s (primeiras %d)", caminho, len(l))
	}
	return l, nome
}

func resumoLista(l []string) string {
	if len(l) == 0 {
		return "(nenhum)"
	}
	if len(l) <= 6 {
		return strings.Join(l, ", ")
	}
	return fmt.Sprintf("%s … (%d no total)", strings.Join(l[:6], ", "), len(l))
}

func parseComPosicional(fs *flag.FlagSet, args []string) []string {
	var pos []string
	resto := args
	for {
		if err := fs.Parse(resto); err != nil {
			fs.Usage()
			fmt.Fprintf(os.Stderr, "\n%s: %v\n", toolName, err)
			os.Exit(2)
		}
		if fs.NArg() == 0 {
			return pos
		}
		pos = append(pos, fs.Arg(0))
		resto = fs.Args()[1:]
	}
}

type listaFlag []string

func (l *listaFlag) String() string     { return strings.Join(*l, ", ") }
func (l *listaFlag) Set(v string) error { *l = append(*l, v); return nil }
