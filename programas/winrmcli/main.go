package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const version = "1.0"

type options struct {
	host       string
	port       int
	ssl        bool
	verify     bool
	path       string
	user       string
	domain     string
	password   string
	ntHash     string
	basic      bool
	command    string
	scriptFile string
	useCmd     bool
	timeout    time.Duration
	execWait   time.Duration
	quiet      bool
	jsonOut    bool
}

func usage() {
	fmt.Fprintf(os.Stderr, `winrmcli %s — cliente WinRM interativo (vários comandos num shell só)

USO
  winrmcli -s <host> -u <usuario> (-w <senha> | -H <nthash>) [-c cmd | -x arq | <stdin>]

Sem -c nem -x, lê comandos do stdin (um por linha) e roda cada um no MESMO shell
remoto; "exit" ou "quit" encerra. Para executar UM comando e sair, use winrm-exec.

CONEXÃO
  -s, -host <host>   host alvo (IP ou nome)
  -p, -port <n>      porta (padrão: 5985; 5986 com -ssl)
  -ssl, -tls         usa HTTPS/5986 (TLS encripta o tráfego WS-Man)
  -verify            valida o certificado TLS (padrão: aceita qualquer)
  -path <caminho>    endpoint WS-Man                               (padrão: /wsman)
  -timeout <s>       timeout por requisição HTTP                   (padrão: 30)
  -exec-timeout <s>  teto de relógio por comando                   (padrão: 180)

AUTENTICAÇÃO
  -u, -user <user>   usuário; aceita DOMINIO\user ou user@dominio
  -d, -domain <dom>  domínio (se não vier embutido no -u)
  -w, -pass <senha>  senha
  -H, -hash <hash>   NT hash (32 hex) para PASS-THE-HASH
  -basic             usa HTTP Basic em vez de NTLM

COMANDOS
  -c <comando>       roda um comando e sai
  -x <arquivo>       roda os comandos de um arquivo (um por linha)
  -cmd               roda via cmd.exe (cwd/ambiente PERSISTEM entre comandos);
                     padrão: PowerShell -EncodedCommand (robusto, mas sem estado entre linhas)

SAÍDA
  -json              NDJSON no stdout (begin/port/finding/loot/end), progresso no stderr
  -q                 sem prompt nem progresso no stderr
  -h, --help         esta ajuda

EXEMPLOS
  # shell interativo (prompt no stderr; use -cmd p/ cwd persistente)
  winrmcli -s 10.0.0.5 -u 'CORP\Administrador' -w 'Senha123' -cmd

  # rodar um roteiro de comandos de coleta
  winrmcli -s dc01 -ssl -u svc -d corp.lab -H <nthash> -x recon.txt

  # pass-the-hash, um comando
  winrmcli -s 10.0.0.5 -u user -d corp -H <nthash> -c 'whoami /all'
`, version)
}

func die(format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	fmt.Fprintf(os.Stderr, "winrmcli: %s\n", msg)
	fmt.Fprintln(os.Stderr, `tente "winrmcli -h"`)
	jsonEnd(false, msg)
	os.Exit(2)
}

func parseArgs(argv []string) *options {
	o := &options{path: "/wsman", timeout: 30 * time.Second, execWait: 180 * time.Second}
	next := func(i *int, name string) string {
		if *i+1 >= len(argv) {
			die("a opção %s exige um valor", name)
		}
		*i++
		return argv[*i]
	}
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		switch a {
		case "-h", "--help":
			usage()
			os.Exit(0)
		case "-s", "-host":
			o.host = next(&i, a)
		case "-p", "-port":
			o.port, _ = strconv.Atoi(next(&i, a))
		case "-ssl", "-tls":
			o.ssl = true
		case "-verify":
			o.verify = true
		case "-path":
			o.path = next(&i, a)
		case "-u", "-user":
			o.user = next(&i, a)
		case "-d", "-domain":
			o.domain = next(&i, a)
		case "-w", "-pass":
			o.password = next(&i, a)
		case "-H", "-hash":
			o.ntHash = strings.TrimSpace(next(&i, a))
		case "-basic":
			o.basic = true
		case "-c", "-command":
			o.command = next(&i, a)
		case "-x", "-script":
			o.scriptFile = next(&i, a)
		case "-cmd":
			o.useCmd = true
		case "-timeout":
			v, _ := strconv.Atoi(next(&i, a))
			o.timeout = time.Duration(v) * time.Second
		case "-exec-timeout":
			v, _ := strconv.Atoi(next(&i, a))
			o.execWait = time.Duration(v) * time.Second
		case "-json", "--json":
			o.jsonOut = true
		case "-q":
			o.quiet = true
		default:
			die("opção desconhecida: %s", a)
		}
	}
	if o.host == "" {
		usage()
		fmt.Fprintln(os.Stderr, "\nwinrmcli: falta -s <host>")
		os.Exit(2)
	}
	if o.user == "" {
		die("falta -u <usuario>")
	}
	if o.port == 0 {
		if o.ssl {
			o.port = 5986
		} else {
			o.port = 5985
		}
	}
	return o
}

func splitUserDomain(rawUser, flagDomain string) (user, domain string) {
	user, domain = rawUser, flagDomain
	if i := strings.IndexAny(rawUser, `\/`); i >= 0 {
		if domain == "" {
			domain = rawUser[:i]
		}
		user = rawUser[i+1:]
	} else if i := strings.IndexByte(rawUser, '@'); i >= 0 {
		if domain == "" {
			domain = rawUser[i+1:]
		}
		user = rawUser[:i]
	}
	return user, domain
}

func userAt(user, domain string) string {
	if domain == "" {
		return user
	}
	return domain + `\` + user
}

func logf(o *options, format string, a ...any) {
	if o.quiet {
		return
	}
	fmt.Fprintf(os.Stderr, format+"\n", a...)
}

func main() {
	o := parseArgs(os.Args[1:])
	jsonOut = o.jsonOut
	if jsonOut {
		jsonBegin(os.Args[1:])
	}

	bareUser, domain := splitUserDomain(o.user, o.domain)

	h := &httpConn{
		host: o.host, port: o.port, ssl: o.ssl, verify: o.verify,
		timeout: o.timeout, path: o.path, user: bareUser, domain: domain,
	}

	var authDesc string
	switch {
	case o.basic:
		if o.password == "" {
			die("-basic exige -w <senha>")
		}
		h.mode = authBasic
		h.basicB64 = b64([]byte(o.user + ":" + o.password))
		authDesc = "HTTP Basic (" + o.user + ")"
	case o.ntHash != "":
		nt, err := hex.DecodeString(o.ntHash)
		if err != nil || len(nt) != 16 {
			die("NT hash inválido (esperado 32 hex)")
		}
		h.mode = authNTLM
		h.ntHash = nt
		authDesc = fmt.Sprintf("NTLM pass-the-hash (%s)", userAt(bareUser, domain))
	case o.password != "":
		nt := ntlmBytes(o.password)
		h.mode = authNTLM
		h.ntHash = nt[:]
		authDesc = fmt.Sprintf("NTLM (%s)", userAt(bareUser, domain))
	default:
		die("falta credencial: use -w <senha> ou -H <nthash>")
	}

	scheme := "http"
	if o.ssl {
		scheme = "https"
	}
	toURL := fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(o.host, strconv.Itoa(o.port)), o.path)

	w := &winrmClient{h: h, toURL: toURL, opTimeout: 60, cmdTimeout: o.execWait}
	defer h.close()

	if jsonOut {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		go func() {
			<-sigCh
			w.deleteShell()
			jsonEnd(false, "interrompido por sinal")
			os.Exit(130)
		}()
	}

	logf(o, "[*] conectando a %s — %s", toURL, authDesc)
	if err := w.openShell(); err != nil {
		die("abrir shell WinRM: %v", err)
	}
	defer w.deleteShell()
	logf(o, "[*] shell aberto (ShellId=%s)%s", w.shellID, shellModeNote(o))

	emit("port", ev{"host": o.host, "port": o.port, "proto": "tcp", "state": "open", "service": "wsman"})

	sess := &session{o: o, w: w, user: bareUser, domain: domain}

	switch {
	case o.command != "":
		exit := sess.run(o.command)
		if exit > 0 && exit < 126 {
			jsonEnd(true, "")
			os.Exit(exit)
		}
	case o.scriptFile != "":
		f, err := os.Open(o.scriptFile)
		if err != nil {
			die("-x: %v", err)
		}
		defer f.Close()
		sess.loop(bufio.NewScanner(f), false)
	default:
		sess.loop(bufio.NewScanner(os.Stdin), true)
	}

	jsonEnd(true, "")
}

func shellModeNote(o *options) string {
	if o.useCmd {
		return " — cmd.exe (cwd persiste)"
	}
	return " — PowerShell (sem estado entre comandos)"
}

type session struct {
	o            *options
	w            *winrmClient
	user, domain string
	ran          bool // ao menos um comando executado
	foothold     bool // finding de foothold já emitido
}

// loop lê comandos de um scanner (REPL ou arquivo). prompt=true mostra o prompt no stderr.
func (s *session) loop(sc *bufio.Scanner, prompt bool) {
	for {
		if prompt && !s.o.quiet && !jsonOut {
			fmt.Fprintf(os.Stderr, "winrmcli %s@%s> ", userAt(s.user, s.domain), s.o.host)
		}
		if !sc.Scan() {
			break
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if line == "exit" || line == "quit" {
			break
		}
		s.run(line)
	}
}

// run executa um comando no shell persistente e devolve o exit code remoto.
func (s *session) run(line string) int {
	o := s.o
	command, args, skip := s.buildCommand(line)
	cmdID, err := s.w.runCommand(command, args, skip)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		return -1
	}
	stdout, stderr, exit, rerr := s.w.receiveOutput(cmdID)
	s.w.signalTerminate(cmdID)
	if rerr != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", rerr)
		return -1
	}
	s.ran = true

	out := string(stdout)
	if len(stderr) > 0 {
		if out != "" && !strings.HasSuffix(out, "\n") {
			out += "\n"
		}
		out += string(stderr)
	}
	if !jsonOut {
		if out != "" {
			fmt.Print(out)
			if !strings.HasSuffix(out, "\n") {
				fmt.Println()
			}
		}
	}

	if !s.foothold {
		s.foothold = true
		target := net.JoinHostPort(o.host, strconv.Itoa(o.port))
		emit("finding", ev{
			"ftype": "winrm-exec", "sev": "high",
			"title":  "Shell remoto via WinRM em " + userAt(s.user, s.domain) + "@" + o.host,
			"detail": fmt.Sprintf("Sessão WinRM autenticada em %s como %s (%s). Execução de comandos no host confirma foothold.", target, userAt(s.user, s.domain), authLabel(o)),
			"host":   o.host, "port": o.port, "alvo": target, "user": userAt(s.user, s.domain),
		})
	}
	preview := strings.TrimSpace(out)
	if len(preview) > 4000 {
		preview = preview[:4000] + "…"
	}
	emit("loot", ev{"key": "winrmcli-out", "cmd": line, "exit": exit, "preview": preview, "bytes": len(out)})
	return exit
}

func (s *session) buildCommand(line string) (string, []string, bool) {
	if s.o.useCmd {
		return line, nil, false
	}
	return "powershell.exe",
		[]string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", psEncode(line)},
		true
}

func authLabel(o *options) string {
	switch {
	case o.basic && o.ssl:
		return "HTTPS/Basic"
	case o.basic:
		return "HTTP/Basic"
	case o.ssl:
		return "HTTPS/NTLM"
	default:
		return "HTTP/NTLM"
	}
}
