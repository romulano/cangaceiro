package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const toolName = "sshprobe"

type ev map[string]any

var (
	jsonOut bool
	enc     *json.Encoder
	nEv     int
	inicio  = time.Now()
)

func emit(kind string, f ev) {
	if !jsonOut {
		return
	}
	f["kind"], f["tool"] = kind, toolName
	if kind != "begin" && kind != "end" && kind != "log" {
		nEv++
	}
	_ = enc.Encode(f)
}

func logf(nivel, format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	if jsonOut {
		emit("log", ev{"level": nivel, "msg": msg})
		return
	}
	fmt.Fprintf(os.Stderr, "[%s] %s\n", nivel, msg)
}

func fim(ok bool, erro string) {
	f := ev{"ok": ok, "count": nEv, "dur_ms": time.Since(inicio).Milliseconds()}
	if erro != "" {
		f["err"] = erro
	}
	emit("end", f)
}

func main() {
	porta := flag.Int("port", 22, "porta do SSH")
	timeout := flag.Duration("timeout", 8*time.Second, "teto por conexão")
	usuario := flag.String("user", "sshprobe", "usuário usado só para perguntar os métodos (nenhum segredo é enviado)")
	semAuth := flag.Bool("no-auth", false, "não pergunta os métodos de autenticação (só banner e KEXINIT)")
	flag.BoolVar(&jsonOut, "json", false, "saída NDJSON")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "uso: sshprobe [-port 22] [-timeout 8s] [-user nome] [-no-auth] [-json] <host>\n\n"+
			"Reconhecimento de SSH só de leitura: banner, algoritmos, host key, métodos de\n"+
			"autenticação e checagem de versão. Não envia senha, não tem wordlist.\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if jsonOut {
		enc = json.NewEncoder(os.Stdout)
	}
	emit("begin", ev{"v": 1, "argv": os.Args[1:], "start": inicio.UTC().Format(time.RFC3339)})
	if flag.NArg() != 1 {
		flag.Usage()
		fim(false, "alvo ausente")
		os.Exit(2)
	}
	host := flag.Arg(0)
	addr := net.JoinHostPort(host, strconv.Itoa(*porta))

	r, err := lerServidor(addr, *timeout)
	if err != nil {
		logf("error", "%s: %v", addr, err)
		fim(false, err.Error())
		os.Exit(1)
	}
	if !jsonOut {
		fmt.Printf("[+] %s  %s\n", addr, r.banner)
	}
	emit("port", ev{"host": host, "port": *porta, "proto": "tcp", "state": "open",
		"service": "ssh", "banner": r.banner, "version": r.versao.texto()})

	if r.kex != nil {
		emit("ssh-algos", ev{"host": host, "port": *porta, "kex": r.kex.kex, "hostkey": r.kex.hostkey,
			"ciphers": r.kex.cifras, "macs": r.kex.macs, "compression": r.kex.compressao})
		if !jsonOut {
			fmt.Printf("    kex:     %s\n    hostkey: %s\n    cifras:  %s\n    macs:    %s\n",
				strings.Join(r.kex.kex, ","), strings.Join(r.kex.hostkey, ","),
				strings.Join(r.kex.cifras, ","), strings.Join(r.kex.macs, ","))
		}
	}

	var metodos []string
	var hk hostKey
	if !*semAuth {
		metodos, hk = metodosDeAuth(addr, *usuario, *timeout)
		if hk.tipo != "" {
			emit("log", ev{"level": "info", "msg": "host key " + hk.tipo + " " + hk.impressao})
		}
		if !jsonOut {
			fmt.Printf("    hostkey: %s %s\n    auth:    %s\n", hk.tipo, hk.impressao, strings.Join(metodos, ","))
		}
	}

	for _, a := range avaliar(host, *porta, r, metodos, hk) {
		emit("finding", a)
		if !jsonOut {
			fmt.Printf("[%s] %s\n      %s\n", a["sev"], a["title"], a["detail"])
		}
	}
	fim(true, "")
}

type versao struct {
	produto  string
	upstream string
	distro   string
	revisao  string
	bruto    string
}

func (v versao) texto() string {
	s := strings.TrimSpace(v.produto + " " + v.upstream)
	if v.distro != "" {
		s += " (" + v.distro + " " + v.revisao + ")"
	}
	return s
}

type kexinit struct {
	kex, hostkey, cifras, macs, compressao []string
}

type leitura struct {
	banner string
	versao versao
	kex    *kexinit
}

var reOpenSSH = regexp.MustCompile(`^SSH-[\d.]+-([A-Za-z]+)[_-]([\w.]+)(?:\s+(\w+)[-_]([\w.+~:-]+))?`)

func parseBanner(b string) versao {
	v := versao{bruto: b}
	if m := reOpenSSH.FindStringSubmatch(b); m != nil {
		v.produto, v.upstream, v.distro, v.revisao = m[1], m[2], m[3], m[4]
	}
	return v
}

func lerServidor(addr string, timeout time.Duration) (*leitura, error) {
	c, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	br := bufio.NewReader(c)
	var banner string
	for i := 0; i < 20; i++ {
		l, err := br.ReadString('\n')
		if err != nil && l == "" {
			return nil, fmt.Errorf("sem banner SSH: %v", err)
		}
		l = strings.TrimRight(l, "\r\n")
		if strings.HasPrefix(l, "SSH-") {
			banner = l
			break
		}
	}
	if banner == "" {
		return nil, errors.New("o serviço não se identificou como SSH")
	}
	r := &leitura{banner: banner, versao: parseBanner(banner)}
	if _, err := c.Write([]byte("SSH-2.0-sshprobe_1.0\r\n")); err != nil {
		return r, nil
	}
	if k, err := lerKexinit(br); err == nil {
		r.kex = k
	} else {
		logf("warn", "KEXINIT não lido: %v", err)
	}
	return r, nil
}

func lerKexinit(r io.Reader) (*kexinit, error) {
	var cab [5]byte
	if _, err := io.ReadFull(r, cab[:]); err != nil {
		return nil, err
	}
	tam := binary.BigEndian.Uint32(cab[:4])
	pad := int(cab[4])
	if tam < 1+17 || tam > 256*1024 || int(tam)-1 < pad {
		return nil, fmt.Errorf("pacote de tamanho inválido (%d)", tam)
	}
	corpo := make([]byte, tam-1)
	if _, err := io.ReadFull(r, corpo); err != nil {
		return nil, err
	}
	payload := corpo[:len(corpo)-pad]
	return parseKexinit(payload)
}

func parseKexinit(p []byte) (*kexinit, error) {
	if len(p) < 17 || p[0] != 20 {
		return nil, errors.New("primeiro pacote não é KEXINIT")
	}
	p = p[17:]
	var listas [][]string
	for i := 0; i < 8; i++ {
		if len(p) < 4 {
			return nil, errors.New("KEXINIT truncado")
		}
		n := binary.BigEndian.Uint32(p[:4])
		if int(n) > len(p)-4 {
			return nil, errors.New("KEXINIT truncado")
		}
		s := string(p[4 : 4+n])
		p = p[4+n:]
		var l []string
		if s != "" {
			l = strings.Split(s, ",")
		}
		listas = append(listas, l)
	}
	return &kexinit{
		kex: listas[0], hostkey: listas[1],
		cifras: uniao(listas[2], listas[3]), macs: uniao(listas[4], listas[5]),
		compressao: uniao(listas[6], listas[7]),
	}, nil
}

func uniao(a, b []string) []string {
	visto := map[string]bool{}
	var out []string
	for _, x := range append(append([]string{}, a...), b...) {
		if !visto[x] {
			visto[x] = true
			out = append(out, x)
		}
	}
	return out
}

type hostKey struct{ tipo, impressao string }

var errSoPerguntando = errors.New("sshprobe: só perguntando o método, nenhum segredo é enviado")

func metodosDeAuth(addr, usuario string, timeout time.Duration) ([]string, hostKey) {
	var hk hostKey
	pedidos := map[string]bool{}
	tentativas := []struct {
		nome string
		auth ssh.AuthMethod
	}{
		{"publickey", ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
			pedidos["publickey"] = true
			return nil, errSoPerguntando
		})},
		{"password", ssh.PasswordCallback(func() (string, error) {
			pedidos["password"] = true
			return "", errSoPerguntando
		})},
		{"keyboard-interactive", ssh.KeyboardInteractive(func(_, _ string, _ []string, _ []bool) ([]string, error) {
			pedidos["keyboard-interactive"] = true
			return nil, errSoPerguntando
		})},
	}
	for _, t := range tentativas {
		cfg := &ssh.ClientConfig{
			User: usuario, Auth: []ssh.AuthMethod{t.auth}, Timeout: timeout,
			HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
				hk = hostKey{tipo: k.Type(), impressao: ssh.FingerprintSHA256(k)}
				return nil
			},
		}
		cli, err := ssh.Dial("tcp", addr, cfg)
		if err == nil {
			cli.Close()
			pedidos["none"] = true
			break
		}
		if !pedidos[t.nome] && !strings.Contains(err.Error(), "unable to authenticate") &&
			!errors.Is(err, errSoPerguntando) {
			logf("warn", "%s: %v", t.nome, err)
		}
	}
	var out []string
	for m := range pedidos {
		out = append(out, m)
	}
	sort.Strings(out)
	return out, hk
}

var backportCorrigido = map[string]map[string]string{
	"8.9p1": {"Ubuntu": "3ubuntu0.10"},
	"9.3p1": {"Ubuntu": "1ubuntu3.6"},
	"9.6p1": {"Ubuntu": "3ubuntu13.3"},
	"9.2p1": {"Debian": "2+deb12u3"},
}

func avaliar(host string, porta int, r *leitura, metodos []string, hk hostKey) []ev {
	var out []ev
	achado := func(ftype, sev, titulo, detalhe string, cmds ...string) {
		a := ev{"ftype": ftype, "sev": sev, "title": titulo, "detail": detalhe,
			"host": host, "port": porta}
		if len(cmds) > 0 {
			a["cmds"] = cmds
		}
		out = append(out, a)
	}
	alvo := fmt.Sprintf("%s:%d", host, porta)

	det := "banner: " + r.banner
	if len(metodos) > 0 {
		det += "; autenticação aceita: " + strings.Join(metodos, ", ")
	}
	if hk.tipo != "" {
		det += "; host key " + hk.tipo + " " + hk.impressao
	}
	achado("ssh-servico", "info", fmt.Sprintf("SSH em %s: %s", alvo, orDesconhecido(r.versao.texto(), r.banner)), det)

	if contem(metodos, "none") {
		achado("ssh-sem-autenticacao", "crit", "SSH aceita login sem autenticação em "+alvo,
			"o servidor aceitou o método \"none\" para o usuário de teste: entra sem senha nem chave",
			"ssh -o PreferredAuthentications=none sshprobe@"+host+" -p "+strconv.Itoa(porta))
	}
	if contem(metodos, "password") || contem(metodos, "keyboard-interactive") {
		achado("ssh-auth-senha", "info", "SSH aceita autenticação por senha em "+alvo,
			"métodos: "+strings.Join(metodos, ", ")+". Credencial vazada em outro serviço pode valer aqui "+
				"(regra ssh-cred, uma tentativa por par). Adivinhar senha continua fora do repertório.")
	}

	if strings.EqualFold(r.versao.produto, "OpenSSH") && r.versao.upstream != "" {
		vul, nota := faixaRegreSSHion(r.versao)
		if vul {
			achado("ssh-cve-2024-6387", "low",
				fmt.Sprintf("OpenSSH %s em %s na faixa do regreSSHion (CVE-2024-6387) — pela versão", r.versao.upstream, alvo),
				"RCE pré-auth por condição de corrida no SIGALRM (glibc, LoginGraceTime). Só a VERSÃO cai na faixa: "+
					"não há prova, e a exploração leva horas de tentativas. "+nota)
		}
	}

	if r.kex != nil {
		chacha := contem(r.kex.cifras, "chacha20-poly1305@openssh.com")
		cbcEtm := algumSufixo(r.kex.cifras, "-cbc") && algumSufixo(r.kex.macs, "-etm@openssh.com")
		estrito := contem(r.kex.kex, "kex-strict-s-v00@openssh.com")
		if (chacha || cbcEtm) && !estrito {
			modo := "chacha20-poly1305@openssh.com"
			if !chacha {
				modo = "CBC com MAC -etm"
			}
			achado("ssh-terrapin", "med", "SSH vulnerável ao Terrapin (CVE-2023-48795) em "+alvo,
				"o KEXINIT oferece "+modo+" e NÃO anuncia kex-strict-s-v00@openssh.com: um atacante em posição de "+
					"MitM pode cortar mensagens do início do canal (ex.: desligar a extensão de ping/keystroke "+
					"obfuscation). Medido no KEXINIT, não pela versão.")
		}
		var fracos []string
		for _, k := range r.kex.kex {
			if strings.HasSuffix(k, "-sha1") || k == "diffie-hellman-group1-sha1" {
				fracos = append(fracos, "kex "+k)
			}
		}
		for _, h := range r.kex.hostkey {
			if h == "ssh-dss" || h == "ssh-rsa" {
				fracos = append(fracos, "hostkey "+h)
			}
		}
		for _, c := range r.kex.cifras {
			if strings.HasSuffix(c, "-cbc") || strings.Contains(c, "arcfour") || strings.Contains(c, "3des") || c == "none" {
				fracos = append(fracos, "cifra "+c)
			}
		}
		for _, m := range r.kex.macs {
			if strings.Contains(m, "md5") || strings.HasSuffix(m, "-96") || m == "none" {
				fracos = append(fracos, "mac "+m)
			}
		}
		if len(fracos) > 0 {
			achado("ssh-algoritmos-fracos", "info", fmt.Sprintf("SSH oferece %d algoritmo(s) fraco(s) em %s", len(fracos), alvo),
				strings.Join(fracos, "; ")+". Higiene de configuração — não é caminho de entrada sozinho.")
		}
	}
	return out
}

func faixaRegreSSHion(v versao) (bool, string) {
	num := strings.SplitN(v.upstream, "p", 2)
	maj, min := 0, 0
	partes := strings.SplitN(num[0], ".", 2)
	maj, _ = strconv.Atoi(partes[0])
	if len(partes) > 1 {
		min, _ = strconv.Atoi(partes[1])
	}
	vv := maj*100 + min
	if !(vv < 404 || (vv >= 805 && vv < 908)) {
		return false, ""
	}
	if fix, ok := backportCorrigido[v.upstream][v.distro]; ok && v.revisao != "" {
		if compararRevisao(v.revisao, fix) >= 0 {
			return false, ""
		}
		return true, fmt.Sprintf("Revisão %s %s é anterior à correção (%s).", v.distro, v.revisao, fix)
	}
	if v.distro != "" {
		return true, fmt.Sprintf("Pacote %s %s: a distro pode ter corrigido por backport sem mudar a versão — confirme no changelog.", v.distro, v.revisao)
	}
	return true, "Sem sufixo de distro no banner."
}

func compararRevisao(a, b string) int {
	ta, tb := blocos(a), blocos(b)
	for i := 0; i < len(ta) && i < len(tb); i++ {
		na, ea := strconv.Atoi(ta[i])
		nb, eb := strconv.Atoi(tb[i])
		switch {
		case ea == nil && eb == nil:
			if na != nb {
				if na < nb {
					return -1
				}
				return 1
			}
		default:
			if c := strings.Compare(ta[i], tb[i]); c != 0 {
				return c
			}
		}
	}
	return len(ta) - len(tb)
}

var reBloco = regexp.MustCompile(`\d+|[^\d]+`)

func blocos(s string) []string { return reBloco.FindAllString(s, -1) }

func contem(l []string, x string) bool {
	for _, y := range l {
		if y == x {
			return true
		}
	}
	return false
}

func algumSufixo(l []string, suf string) bool {
	for _, y := range l {
		if strings.HasSuffix(y, suf) {
			return true
		}
	}
	return false
}

func orDesconhecido(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
