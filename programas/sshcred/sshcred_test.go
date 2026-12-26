package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestUidDeEUsuario(t *testing.T) {
	out := "uid=1001(rhbackup) gid=1001(rhbackup) grupos=1001(rhbackup)"
	if got := uidDe(out); got != 1001 {
		t.Errorf("uid lido errado: %d", got)
	}
	if got := usuarioDe(out); got != "rhbackup" {
		t.Errorf("usuário lido errado: %q", got)
	}
	if got := uidDe("saída estranha"); got != -1 {
		t.Errorf("sem uid na saída o valor precisa ser desconhecido (-1), veio %d", got)
	}
}

func TestFlagsEmNaoRepete(t *testing.T) {
	s := "flag{abc-123-def}\noutra linha\nflag{abc-123-def}\nflag{segunda}"
	got := flagsEm(s)
	if len(got) != 2 || got[0] != "flag{abc-123-def}" || got[1] != "flag{segunda}" {
		t.Errorf("flags extraídas erradas: %v", got)
	}
}

func TestCapsDacOverrideVemComComandoDeLeitura(t *testing.T) {
	out := "/usr/bin/mtr-packet cap_net_raw=ep\n/usr/bin/gdb cap_dac_override=ep\n/usr/bin/ping cap_net_raw=ep"
	achados := capsPerigosas(out)
	if len(achados) != 1 {
		t.Fatalf("cap_net_raw é ruído de instalação padrão; esperava 1 achado, veio %d: %+v", len(achados), achados)
	}
	a := achados[0]
	if a.caminho != "/usr/bin/gdb" {
		t.Errorf("caminho errado: %q", a.caminho)
	}
	if len(a.cmds) == 0 || !strings.Contains(strings.Join(a.cmds, " "), "python") {
		t.Errorf("cap_dac_override em gdb precisa vir com o comando de leitura arbitrária: %v", a.cmds)
	}
	if !strings.Contains(a.porque, "ESCRITA") {
		t.Errorf("a semântica da capability precisa estar no achado: %q", a.porque)
	}
}

func TestCapsSetuidEmInterpretador(t *testing.T) {
	achados := capsPerigosas("/usr/bin/python3.11 cap_setuid=ep")
	if len(achados) != 1 || !strings.Contains(achados[0].porque, "setuid(0)") {
		t.Fatalf("cap_setuid não reconhecida: %+v", achados)
	}
}

func TestSudoAchados(t *testing.T) {
	if a := sudoAchados("sudo: a password is required"); a != nil {
		t.Errorf("sudo pedindo senha não é achado: %+v", a)
	}
	if a := sudoAchados(""); a != nil {
		t.Errorf("saída vazia não é achado: %+v", a)
	}
	a := sudoAchados("User rhbackup may run the following commands:\n    (ALL : ALL) NOPASSWD: ALL")
	if a == nil || a.ftype != "privesc-sudo-all" || a.sev != "crit" {
		t.Fatalf("sudo irrestrito não reconhecido: %+v", a)
	}
	b := sudoAchados("    (root) NOPASSWD: /usr/bin/tar")
	if b == nil || b.ftype != "privesc-sudo" {
		t.Fatalf("sudo NOPASSWD específico não reconhecido: %+v", b)
	}
}

func TestArgvDoBeginMascaraSenha(t *testing.T) {
	argv := []string{"alvo.lab", "-u", "rhbackup", "-pw", "Bkp@Server#2024", "-json"}
	san := sanitizeArgv(argv)
	for _, a := range san {
		if strings.Contains(a, "Bkp@Server#2024") {
			t.Fatalf("a senha NAO pode aparecer no argv do begin: %v", san)
		}
	}
	mascarada := false
	for i, a := range san {
		if a == "-pw" && i+1 < len(san) && san[i+1] == "***" {
			mascarada = true
		}
	}
	if !mascarada {
		t.Fatalf("o valor de -pw tem de vir mascarado por ***: %v", san)
	}
}

type servidorFalso struct {
	ln         net.Listener
	senha      string
	mu         sync.Mutex
	tentativas int
}

func novoServidorFalso(t *testing.T, senha string) *servidorFalso {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gerando chave: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &servidorFalso{ln: ln, senha: senha}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			s.mu.Lock()
			s.tentativas++
			s.mu.Unlock()
			if string(pass) == s.senha {
				return nil, nil
			}
			return nil, ssh.ErrNoAuth
		},
	}
	cfg.AddHostKey(signer)

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					c.Close()
					return
				}
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					ch.Reject(ssh.Prohibited, "sem shell no teste")
				}
				conn.Close()
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return s
}

func (s *servidorFalso) addr() (string, int) {
	h, p, _ := net.SplitHostPort(s.ln.Addr().String())
	n := 0
	for _, c := range p {
		n = n*10 + int(c-'0')
	}
	return h, n
}

func dial(t *testing.T, s *servidorFalso, senha string) error {
	t.Helper()
	host, port := s.addr()
	cfg := &ssh.ClientConfig{
		User:            "rhbackup",
		Auth:            []ssh.AuthMethod{ssh.Password(senha)},
		Timeout:         3 * time.Second,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}
	cli, err := ssh.Dial("tcp", net.JoinHostPort(host, itoaPorta(port)), cfg)
	if err == nil {
		cli.Close()
	}
	return err
}

func itoaPorta(p int) string {
	if p == 0 {
		return "0"
	}
	var b []byte
	for p > 0 {
		b = append([]byte{byte('0' + p%10)}, b...)
		p /= 10
	}
	return string(b)
}

func TestSenhaErradaNaoRepeteATentativa(t *testing.T) {
	s := novoServidorFalso(t, "certa")
	if err := dial(t, s, "errada"); err == nil {
		t.Fatal("senha errada não podia autenticar")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tentativas != 1 {
		t.Errorf("uma execução tem de gastar UMA tentativa; o servidor contou %d", s.tentativas)
	}
}

func TestSenhaCertaAutentica(t *testing.T) {
	s := novoServidorFalso(t, "Bkp@Server#2024")
	if err := dial(t, s, "Bkp@Server#2024"); err != nil {
		t.Fatalf("credencial válida não autenticou: %v", err)
	}
}
