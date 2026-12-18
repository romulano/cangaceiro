package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

const version = "1.0"
const toolName = "formbrute"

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

type listaFlag []string

func (l *listaFlag) String() string     { return strings.Join(*l, ", ") }
func (l *listaFlag) Set(v string) error { *l = append(*l, v); return nil }

type opcoes struct {
	url           string
	usuario       string
	listaUsuarios string
	senha         string
	listaSenhas   string
	max           int
	threads       int
	rate          float64
	timeout       time.Duration
	falha         string
	sucesso       string
	cookie        string
	headers       listaFlag
	userAgent     string
	continuar     bool
	spray         bool
	porUsuario    bool
	descobrir     bool
	api           bool
	soDetectar    bool
	campoUsuario  string
	campoSenha    string
	proxy         string
	saida         string
	limiar        int
	verbose       bool
	jsonOut       bool
}

func uso() {
	fmt.Fprintf(os.Stderr, `formbrute %s — acha o formulário de login da página e faz brute force nele

USO
  formbrute -u <url> [opções]

O que ele faz sozinho, sem flag nenhuma:
  • acha o formulário de login (ou HTTP Basic, ou o endpoint JSON de uma SPA);
    se a URL dada não tiver formulário, procura em %d caminhos comuns (-descobrir=false desliga)
  • identifica os campos de usuário e senha e reenvia os demais (hidden/CSRF, checkbox, submit)
  • usuário: usa o que estiver SETADO no HTML; se não houver, varre %d usuários comuns
  • senha: rockyou do SecLists (as %d primeiras, -max muda), com senhas de CTF e
    derivadas do usuário (login, login123, Login@123…) na frente
  • aprende a cara da FALHA com credenciais impossíveis e confirma todo acerto

ALVO
  -u <url>          URL da página de login, ou a raiz do site
  -descobrir=false  não procurar páginas de login em outros caminhos
  -api=false        não procurar endpoint JSON de login quando não houver formulário
  -so-detectar      só mostra o que encontrou (formulário, campos, oráculo) e sai

CREDENCIAIS
  -l <usuario>      um usuário         | -L <arquivo>  lista de usuários
  -p <senha>        uma senha          | -P <arquivo>  wordlist (padrão: rockyou do SecLists)
  -max <n>          quantas senhas usar da wordlist (padrão %d; 0 = todas)
  -spray            uma senha para todos os usuários antes de trocar de senha (padrão com >1 usuário)
  -por-usuario      esgota a wordlist de um usuário antes do próximo

ORÁCULO (por padrão é calibrado sozinho)
  -F <str>          string que indica FALHA
  -S <str>          string que indica SUCESSO
  -limiar <n>       distância de Hamming para "corpo diferente da falha" (padrão 6)
  -campo-usuario    força o name do campo de usuário
  -campo-senha      força o name do campo de senha

REDE E SAÍDA
  -t <n>            requisições em paralelo (padrão 8)
  -rate <n/s>       teto de requisições por segundo (0 = sem teto)
  -timeout <dur>    timeout por requisição (padrão 12s)
  -H "K: V"         header extra (repetível)      -b <cookies>   header Cookie
  -A <ua>           User-Agent                     -proxy <url>   proxy HTTP
  -a                continua depois do primeiro acerto
  -o <arquivo>      grava as credenciais achadas (user:senha por linha)
  -v                mostra cada tentativa (status, tamanho, redirect) no stderr
  -json             NDJSON em stdout (contrato em ../EVENTOS.md)

EXEMPLOS
  # o caso da ferramenta: só a URL
  formbrute -u http://alvo.lab/login

  # a raiz do site: ele procura a página de login sozinho
  formbrute -u http://172.20.11.5/ -t 12

  # ver o que ele detectou sem disparar uma senha sequer
  formbrute -u http://alvo.lab/admin -so-detectar

  # usuário conhecido, wordlist inteira, alvo que bloqueia por tentativa
  formbrute -u http://alvo.lab/login -l magnus -max 0 -t 2 -rate 5

  # alimentar o relatório da máquina
  formbrute -u http://alvo.lab/login -json | tee ctf-01/logs/formbrute.ndjson

Sai com 0 quando achou credencial, 1 quando não achou, 2 em erro de uso.
Brute force é ÚLTIMO recurso (ctf.md §3): se está arrastando, o vetor é outro.
`, version, len(caminhosLogin), len(usuariosComuns), 5000, 5000)
}

func parse(args []string) opcoes {
	var o opcoes
	fs := flag.NewFlagSet(toolName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = uso
	fs.StringVar(&o.url, "u", "", "")
	fs.StringVar(&o.usuario, "l", "", "")
	fs.StringVar(&o.listaUsuarios, "L", "", "")
	fs.StringVar(&o.senha, "p", "", "")
	fs.StringVar(&o.listaSenhas, "P", "", "")
	fs.IntVar(&o.max, "max", 5000, "")
	fs.IntVar(&o.threads, "t", 8, "")
	fs.Float64Var(&o.rate, "rate", 0, "")
	fs.DurationVar(&o.timeout, "timeout", 12*time.Second, "")
	fs.StringVar(&o.falha, "F", "", "")
	fs.StringVar(&o.sucesso, "S", "", "")
	fs.StringVar(&o.cookie, "b", "", "")
	fs.Var(&o.headers, "H", "")
	fs.StringVar(&o.userAgent, "A", "formbrute/"+version, "")
	fs.BoolVar(&o.continuar, "a", false, "")
	fs.BoolVar(&o.spray, "spray", false, "")
	fs.BoolVar(&o.porUsuario, "por-usuario", false, "")
	fs.BoolVar(&o.descobrir, "descobrir", true, "")
	fs.BoolVar(&o.api, "api", true, "")
	fs.BoolVar(&o.soDetectar, "so-detectar", false, "")
	fs.StringVar(&o.campoUsuario, "campo-usuario", "", "")
	fs.StringVar(&o.campoSenha, "campo-senha", "", "")
	fs.StringVar(&o.proxy, "proxy", "", "")
	fs.StringVar(&o.saida, "o", "", "")
	fs.IntVar(&o.limiar, "limiar", 6, "")
	fs.BoolVar(&o.verbose, "v", false, "")
	fs.BoolVar(&o.jsonOut, "json", false, "")

	if err := fs.Parse(args); err != nil {
		uso()
		fmt.Fprintf(os.Stderr, "\n%s: %v\n", toolName, err)
		os.Exit(2)
	}
	if o.url == "" {
		if rest := fs.Args(); len(rest) == 1 {
			o.url = rest[0]
		} else {
			uso()
			fmt.Fprintf(os.Stderr, "\n%s: falta -u\n", toolName)
			os.Exit(2)
		}
	}
	if !strings.Contains(o.url, "://") {
		o.url = "http://" + o.url
	}
	if _, err := url.Parse(o.url); err != nil {
		uso()
		fmt.Fprintf(os.Stderr, "\n%s: URL inválida: %v\n", toolName, err)
		os.Exit(2)
	}
	if o.threads < 1 {
		o.threads = 1
	}
	if o.rate < 0 {
		uso()
		fmt.Fprintf(os.Stderr, "\n%s: -rate não pode ser negativo\n", toolName)
		os.Exit(2)
	}
	if o.limiar < 1 {
		o.limiar = 1
	}
	return o
}

func main() {
	o := parse(os.Args[1:])
	jsonOut = o.jsonOut
	emitBegin(os.Args[1:])

	sigCtx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	ctx, stop := context.WithCancel(sigCtx)
	defer stop()

	tr, err := novoTransporte(o)
	if err != nil {
		fatal("proxy: %v", err)
	}
	b := &bruteforce{o: o, tr: tr, stop: stop, inicio: time.Now()}
	b.cli = novoCliente(tr, o.timeout)
	if o.rate > 0 {
		tk := time.NewTicker(time.Duration(float64(time.Second) / o.rate))
		defer tk.Stop()
		b.tokens = tk.C
	}

	alvo, err := b.descobrir(ctx)
	if err != nil {
		fatal("alvo inalcançável: %v", err)
	}
	if alvo == nil {
		diga("[-] nenhum ponto de autenticação encontrado em %s", o.url)
		aviso("olhei: a página dada, %d caminhos comuns e os scripts referenciados", len(caminhosLogin))
		aviso("se você sabe onde é o login, aponte a URL exata com -u; se o campo tem nome exótico, use -campo-usuario/-campo-senha")
		emitEnd(true, "")
		os.Exit(1)
	}
	b.alvo = alvo
	if alvo.Form != nil {
		b.aplicarForcado(alvo.Form)
		alvo.UsuarioFixo = alvo.Form.UsuarioPreSetado()
	}
	relatarAlvo(alvo)

	usuarios, origem := escolherUsuarios(o, alvo)
	if o.soDetectar {
		diga("[*] usuários que seriam testados (%s): %s", origem, resumoLista(usuarios))
		emitEnd(true, "")
		return
	}

	senhas, fonte, err := carregarSenhas(o)
	if err != nil {
		fatal("%v", err)
	}
	if len(usuarios) > 1 && !o.porUsuario {
		o.spray = true
	}
	if o.porUsuario {
		o.spray = false
	}
	b.o = o

	if o.saida != "" {
		fh, err := os.OpenFile(o.saida, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			fatal("-o %s: %v", o.saida, err)
		}
		defer fh.Close()
		b.saida = fh
	}

	primeiro := ""
	if len(usuarios) > 0 {
		primeiro = usuarios[0]
	}
	if err := b.calibrar(ctx, primeiro); err != nil {
		fatal("%v", err)
	}
	diga("[*] usuários (%s): %s", origem, resumoLista(usuarios))
	diga("[*] senhas: %d de %s + %d sementes + derivadas do usuário", len(senhas), fonte, len(senhasSemente))
	diga("[*] oráculo: %s", b.descreverOraculo())
	if alvo.Dinamico {
		aviso("token dinâmico detectado: cada tentativa recarrega a página (metade da velocidade, mas é o que o alvo exige)")
	}
	if b.base.Erro == "" && !b.base.Estavel && o.falha == "" && o.sucesso == "" {
		aviso("a resposta de falha NÃO é estável e não tem mensagem de erro reconhecível — o oráculo aqui é fraco; se vier ruído, force com -F/-S")
	}

	total := len(usuarios) * (len(senhas) + len(senhasSemente) + 8)
	ordem := "spray (senha × todos os usuários)"
	if !o.spray {
		ordem = "por usuário"
	}
	diga("[*] atacando %s em ordem de %s, %d em paralelo", alvo.Envio, ordem, o.threads)
	b.rodar(ctx, usuarios, senhas, total)

	ok, errMsg := b.fim()
	n := len(b.achados)
	if n == 0 {
		diga("[-] nenhuma credencial válida em %d tentativas (%s)", b.feitas, time.Since(b.inicio).Round(time.Second))
		if errMsg == "" {
			aviso("lembrete do playbook: brute force é último recurso. Sem acerto nas listas comuns, o vetor provavelmente é outro (SQLi no login, credencial vazada em .env/git, sessão previsível)")
		}
	} else {
		diga("[+] %d credencial(is) válida(s) em %d tentativas (%s)", n, b.feitas, time.Since(b.inicio).Round(time.Second))
	}
	emitEnd(ok, errMsg)
	if n > 0 {
		os.Exit(0)
	}
	os.Exit(1)
}

func (b *bruteforce) fim() (bool, string) {
	if b.respostas > 0 || b.erros == 0 {
		return true, ""
	}
	b.mu.Lock()
	ultimo := b.ultimoEr
	b.mu.Unlock()
	return false, fmt.Sprintf("nenhuma resposta do alvo em %d tentativa(s): %s", b.erros, ultimo)
}

func fatal(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "%s: %s\n", toolName, fmt.Sprintf(f, a...))
	emitEnd(false, fmt.Sprintf(f, a...))
	os.Exit(1)
}

func relatarAlvo(a *Alvo) {
	switch a.Tipo {
	case "basic":
		diga("[*] alvo: HTTP Basic em %s%s", a.Envio, tituloEntre(a.Titulo))
	case "api":
		diga("[*] alvo: endpoint JSON %s (chaves %q/%q)%s", a.Envio, a.Chaves[0], a.Chaves[1], tituloEntre(a.Titulo))
	default:
		f := a.Form
		var hid []string
		for _, c := range f.Ocultos() {
			hid = append(hid, c.Nome)
		}
		extra := ""
		if len(hid) > 0 {
			extra = ", hidden: " + strings.Join(hid, ",")
			if a.Dinamico {
				extra += " (dinâmico)"
			}
		}
		if f.Solto {
			extra += ", sem <form> (campos soltos: submit por JavaScript)"
		}
		diga("[*] alvo: %s %s%s", f.Metodo, a.Envio, tituloEntre(a.Titulo))
		diga("[*] campos: usuario=%q senha=%q%s", f.NomeUsuario(), f.NomeSenha(), extra)
		if a.UsuarioFixo != "" {
			diga("[*] usuário já setado no HTML: %q — a lista de usuários comuns não será usada", a.UsuarioFixo)
		}
	}
	emit("finding", ev{
		"ftype": "login-form", "sev": "info",
		"title":  "formulário de autenticação",
		"detail": detalheAlvo(a),
		"url":    a.Envio,
		"alvo":   a.Tipo,
		"cmds":   comandosDoAlvo(a),
	})
}

func tituloEntre(t string) string {
	if t == "" {
		return ""
	}
	return " — " + t
}

func detalheAlvo(a *Alvo) string {
	if a.Tipo != "form" {
		return fmt.Sprintf("tipo=%s envio=%s", a.Tipo, a.Envio)
	}
	return fmt.Sprintf("tipo=form metodo=%s envio=%s usuario=%s senha=%s hidden=%d dinamico=%v usuario_setado=%q",
		a.Form.Metodo, a.Envio, a.Form.NomeUsuario(), a.Form.NomeSenha(), len(a.Form.Ocultos()), a.Dinamico, a.UsuarioFixo)
}

func comandosDoAlvo(a *Alvo) []string {
	proprio := "formbrute -u " + shq(a.Pagina) + " -L usuarios.txt -P rockyou.txt"
	eq := comandoEquivalente(a)
	if a.Dinamico {
		return []string{proprio, eq + "   # token dinâmico: esta linha precisa de um token novo a cada tentativa"}
	}
	return []string{proprio, eq}
}

func comandoEquivalente(a *Alvo) string {
	switch a.Tipo {
	case "basic":
		return fmt.Sprintf("httpbrute -u %s -m basic -L usuarios.txt -P rockyou.txt -t 8", shq(a.Envio))
	case "api":
		corpo := fmt.Sprintf(`{"%s":"^USER^","%s":"^PASS^"}`, a.Chaves[0], a.Chaves[1])
		return fmt.Sprintf("httpbrute -u %s -m json -d %s -L usuarios.txt -P rockyou.txt -t 8", shq(a.Envio), shq(corpo))
	}
	f := a.Form
	vals := montarValores(f, tentativa{"^USER^", "^PASS^"})
	corpo, _ := url.QueryUnescape(vals.Encode())
	modo := "post-form"
	if f.Metodo == "GET" {
		modo = "get-form"
	}
	return fmt.Sprintf("httpbrute -u %s -m %s -d %s -L usuarios.txt -P rockyou.txt -t 8",
		shq(a.Envio), modo, shq(corpo))
}

func escolherUsuarios(o opcoes, a *Alvo) ([]string, string) {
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
	case a.Tipo == "form" && a.Form.IdxUsuario < 0:
		return []string{""}, "formulário sem campo de usuário"
	case a.UsuarioFixo != "":
		return []string{a.UsuarioFixo}, "valor já setado no formulário"
	}

	comuns := usuariosComuns
	if !precisaEmail(a) {
		return comuns, "lista embutida de usuários comuns"
	}
	var out []string
	visto := map[string]bool{}
	add := func(s string) {
		if s != "" && !visto[s] {
			visto[s] = true
			out = append(out, s)
		}
	}
	for _, e := range a.Emails {
		add(e)
	}
	if d := dominioDe(a); d != "" {
		for _, u := range comuns {
			add(u + "@" + d)
		}
	}
	for _, u := range comuns {
		add(u)
	}
	return out, "e-mails da página + usuários comuns no domínio"
}

func precisaEmail(a *Alvo) bool {
	if a.Tipo == "api" {
		return strings.Contains(a.Chaves[0], "mail")
	}
	if a.Tipo != "form" || a.Form.IdxUsuario < 0 {
		return false
	}
	c := a.Form.Campos[a.Form.IdxUsuario]
	return c.Tipo == "email" || strings.Contains(strings.ToLower(c.Nome), "mail")
}

func dominioDe(a *Alvo) string {
	for _, e := range a.Emails {
		if i := strings.IndexByte(e, '@'); i > 0 {
			return e[i+1:]
		}
	}
	u, err := url.Parse(a.Envio)
	if err != nil {
		return ""
	}
	h := u.Hostname()
	if net.ParseIP(h) != nil || !strings.Contains(h, ".") {
		return ""
	}
	return h
}

func carregarSenhas(o opcoes) ([]string, string, error) {
	if o.senha != "" {
		return []string{o.senha}, "-p", nil
	}
	caminho := o.listaSenhas
	if caminho == "" || caminho == "rock" || caminho == "rockyou" {
		caminho = caminhoRockyou()
		if caminho == "" {
			return nil, "", fmt.Errorf("não achei a rockyou (procurei em $SECLISTS, ./seclists, /usr/share/seclists e /usr/share/wordlists) — passe -P <arquivo> ou -p <senha>")
		}
	}
	l, err := lerLista(caminho, o.max)
	if err != nil {
		return nil, "", fmt.Errorf("-P %s: %v", caminho, err)
	}
	if len(l) == 0 {
		return nil, "", fmt.Errorf("-P %s: wordlist vazia", caminho)
	}
	nome := caminho
	if o.max > 0 {
		nome = fmt.Sprintf("%s (primeiras %d)", caminho, len(l))
	}
	return l, nome, nil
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
