package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type servidor struct {
	ln       net.Listener
	mu       sync.Mutex
	segredos int
}

func novoServidor(t *testing.T, comSenha, comKbd, comChave bool) *servidor {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &servidor{ln: ln}
	cfg := &ssh.ServerConfig{ServerVersion: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"}
	if comSenha {
		cfg.PasswordCallback = func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			s.mu.Lock()
			s.segredos++
			s.mu.Unlock()
			return nil, ssh.ErrNoAuth
		}
	}
	if comKbd {
		cfg.KeyboardInteractiveCallback = func(_ ssh.ConnMetadata, ch ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			resp, err := ch("", "", []string{"Password: "}, []bool{false})
			if err == nil && len(resp) > 0 {
				s.mu.Lock()
				s.segredos++
				s.mu.Unlock()
			}
			return nil, ssh.ErrNoAuth
		}
	}
	if comChave {
		cfg.PublicKeyCallback = func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			s.mu.Lock()
			s.segredos++
			s.mu.Unlock()
			return nil, ssh.ErrNoAuth
		}
	}
	cfg.AddHostKey(signer)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				conn, _, _, err := ssh.NewServerConn(c, cfg)
				if err == nil {
					conn.Close()
				}
				c.Close()
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return s
}

func TestSondaLeServidorSemMandarSegredo(t *testing.T) {
	s := novoServidor(t, true, true, true)
	addr := s.ln.Addr().String()

	r, err := lerServidor(addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if r.versao.produto != "OpenSSH" || r.versao.upstream != "8.9p1" || r.versao.distro != "Ubuntu" || r.versao.revisao != "3ubuntu0.6" {
		t.Errorf("banner mal lido: %+v", r.versao)
	}
	if r.kex == nil || len(r.kex.kex) == 0 || len(r.kex.cifras) == 0 {
		t.Fatalf("KEXINIT não lido: %+v", r.kex)
	}
	met, hk := metodosDeAuth(addr, "sshprobe", 3*time.Second)
	if strings.Join(met, ",") != "keyboard-interactive,password,publickey" {
		t.Errorf("métodos: %v", met)
	}
	if hk.tipo != "ssh-ed25519" || !strings.HasPrefix(hk.impressao, "SHA256:") {
		t.Errorf("host key: %+v", hk)
	}
	if s.segredos != 0 {
		t.Fatalf("a sonda mandou %d credencial(is) ao servidor — o contrato é zero", s.segredos)
	}

	achados := avaliar("127.0.0.1", 22, r, met, hk)
	tipos := map[string]ev{}
	for _, a := range achados {
		tipos[a["ftype"].(string)] = a
	}
	if _, ok := tipos["ssh-cve-2024-6387"]; !ok {
		t.Error("8.9p1 Ubuntu-3ubuntu0.6 devia cair na faixa do regreSSHion")
	}
	if _, ok := tipos["ssh-auth-senha"]; !ok {
		t.Error("autenticação por senha aceita devia ser registrada")
	}
	if _, ok := tipos["ssh-terrapin"]; ok {
		t.Error("servidor com kex-strict não é Terrapin")
	}
}

func TestSoChaveNaoViraAuthSenha(t *testing.T) {
	s := novoServidor(t, false, false, true)
	met, _ := metodosDeAuth(s.ln.Addr().String(), "sshprobe", 3*time.Second)
	if strings.Join(met, ",") != "publickey" {
		t.Errorf("só publickey: %v", met)
	}
	for _, a := range avaliar("h", 22, &leitura{banner: "SSH-2.0-OpenSSH_9.9"}, met, hostKey{}) {
		if a["ftype"] == "ssh-auth-senha" {
			t.Error("sem senha aceita não há achado de senha")
		}
	}
}

func TestFaixaDoRegreSSHion(t *testing.T) {
	casos := map[string]bool{
		"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10": false,
		"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.13": false,
		"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6":  true,
		"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3":   false,
		"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2":   true,
		"SSH-2.0-OpenSSH_9.7p1":                    true,
		"SSH-2.0-OpenSSH_9.8p1":                    false,
		"SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u3":   false,
		"SSH-2.0-OpenSSH_4.3p2":                    true,
	}
	for b, quer := range casos {
		if vul, _ := faixaRegreSSHion(parseBanner(b)); vul != quer {
			t.Errorf("%s: vulnerável=%v, queria %v", b, vul, quer)
		}
	}
}

func kexinitCru(kex, cifras, macs string) []byte {
	p := []byte{20}
	p = append(p, make([]byte, 16)...)
	for _, l := range []string{kex, "ssh-ed25519", cifras, cifras, macs, macs, "none", "none", "", ""} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(l)))
		p = append(p, n[:]...)
		p = append(p, l...)
	}
	return append(p, 0, 0, 0, 0, 0)
}

func TestTerrapinPeloKexinit(t *testing.T) {
	vul, err := parseKexinit(kexinitCru("curve25519-sha256", "chacha20-poly1305@openssh.com,aes128-ctr", "hmac-sha2-256"))
	if err != nil {
		t.Fatal(err)
	}
	ok, err := parseKexinit(kexinitCru("curve25519-sha256,kex-strict-s-v00@openssh.com", "chacha20-poly1305@openssh.com", "hmac-sha2-256"))
	if err != nil {
		t.Fatal(err)
	}
	tem := func(k *kexinit, ftype string) bool {
		for _, a := range avaliar("h", 22, &leitura{banner: "SSH-2.0-x", kex: k}, nil, hostKey{}) {
			if a["ftype"] == ftype {
				return true
			}
		}
		return false
	}
	if !tem(vul, "ssh-terrapin") {
		t.Error("chacha20 sem kex estrito é Terrapin")
	}
	if tem(ok, "ssh-terrapin") {
		t.Error("com kex-strict não é Terrapin")
	}
	fraco, _ := parseKexinit(kexinitCru("diffie-hellman-group1-sha1", "aes128-cbc", "hmac-md5"))
	if !tem(fraco, "ssh-algoritmos-fracos") {
		t.Error("group1-sha1, cbc e md5 deviam aparecer como fracos")
	}
}
