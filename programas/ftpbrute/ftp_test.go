package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeFTP struct {
	usuario, senha string
	anon           bool
	tentativas     int64
	limite         int64
	ln             net.Listener
	wg             sync.WaitGroup
}

func novoFakeFTP(t *testing.T, f *fakeFTP) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.ln = ln
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.atende(c)
		}
	}()
	t.Cleanup(func() { ln.Close(); f.wg.Wait() })
	return ln.Addr().String()
}

func (f *fakeFTP) atende(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	if f.limite > 0 && atomic.LoadInt64(&f.tentativas) >= f.limite {
		fmt.Fprint(c, "421 Too many connections from this IP\r\n")
		return
	}
	fmt.Fprint(c, "220-Bem-vindo ao FTP interno\r\n220-Uso restrito\r\n220 (vsFTPd 3.0.3)\r\n")
	usuario := ""
	for {
		linha, err := br.ReadString('\n')
		if err != nil {
			return
		}
		campos := strings.SplitN(strings.TrimRight(linha, "\r\n"), " ", 2)
		cmd := strings.ToUpper(campos[0])
		arg := ""
		if len(campos) > 1 {
			arg = campos[1]
		}
		switch cmd {
		case "FEAT":
			fmt.Fprint(c, "211-Features:\r\n UTF8\r\n211 End\r\n")
		case "USER":
			usuario = arg
			if f.anon && (arg == "anonymous" || arg == "ftp") {
				fmt.Fprint(c, "230 Login successful.\r\n")
				continue
			}
			fmt.Fprint(c, "331 Please specify the password.\r\n")
		case "PASS":
			atomic.AddInt64(&f.tentativas, 1)
			if usuario == f.usuario && arg == f.senha {
				fmt.Fprint(c, "230 Login successful.\r\n")
			} else {
				fmt.Fprint(c, "530 Login incorrect.\r\n")
			}
		case "SYST":
			fmt.Fprint(c, "215 UNIX Type: L8\r\n")
		case "PWD":
			fmt.Fprint(c, "257 \"/\" is the current directory\r\n")
		case "QUIT":
			fmt.Fprint(c, "221 Goodbye.\r\n")
			return
		default:
			fmt.Fprint(c, "502 Command not implemented.\r\n")
		}
	}
}

func motorTeste(addr string, p protocolo) (*motor, *comum, context.CancelFunc) {
	host, porta, _ := net.SplitHostPort(addr)
	o := &comum{alvo: host, threads: 2, timeout: 3 * time.Second}
	fmt.Sscanf(porta, "%d", &o.porta)
	ctx, stop := context.WithCancel(context.Background())
	m := &motor{o: o, p: p, stop: stop, inicio: time.Now(), servico: "ftp", ftype: "ftp-credencial-fraca"}
	_ = ctx
	return m, o, stop
}

func TestFTPAchaCredencialComBannerMultilinha(t *testing.T) {
	f := &fakeFTP{usuario: "backup", senha: "monkey"}
	addr := novoFakeFTP(t, f)
	p := &ftpProto{addr: addr, timeout: 3 * time.Second}
	if _, err := p.Preparar(context.Background()); err != nil {
		t.Fatalf("preparar: %v", err)
	}
	if !strings.Contains(p.Banner, "220-") && !strings.Contains(p.Banner, "Bem-vindo") {
		t.Fatalf("banner=%q", p.Banner)
	}
	m, _, stop := motorTeste(addr, p)
	defer stop()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	m.stop = cancel
	m.rodar(ctx, []string{"backup"}, []string{"letmein", "monkey", "dragon"}, 0)
	if len(m.achados) != 1 || m.achados[0].senha != "monkey" {
		t.Fatalf("achados=%+v (tentativas=%d)", m.achados, m.feitas)
	}
}

func TestFTPRecusaNaoViraCredencial(t *testing.T) {
	f := &fakeFTP{usuario: "backup", senha: "senha-que-ninguem-tem"}
	addr := novoFakeFTP(t, f)
	p := &ftpProto{addr: addr, timeout: 3 * time.Second}
	m, _, stop := motorTeste(addr, p)
	defer stop()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	m.stop = cancel
	m.rodar(ctx, []string{"backup"}, []string{"a", "b", "c"}, 0)
	if len(m.achados) != 0 {
		t.Fatalf("inventou credencial: %+v", m.achados)
	}
	if m.respostas == 0 {
		t.Fatal("nenhuma resposta contabilizada — o teste não exercitou nada")
	}
}

func TestFTPParaNoLimiteDeConexoes(t *testing.T) {
	f := &fakeFTP{usuario: "x", senha: "y", limite: 3}
	addr := novoFakeFTP(t, f)
	p := &ftpProto{addr: addr, timeout: 3 * time.Second}
	m, _, _ := motorTeste(addr, p)
	m.o.threads = 1
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	m.stop = cancel
	senhas := make([]string, 50)
	for i := range senhas {
		senhas[i] = fmt.Sprintf("s%d", i)
	}
	m.rodar(ctx, []string{"x"}, senhas, 0)
	if m.travou == 0 {
		t.Fatal("não detectou o 421 como bloqueio")
	}
	if m.feitas > 20 {
		t.Fatalf("continuou martelando depois do bloqueio: %d tentativas", m.feitas)
	}
}

func TestFTPAcessoAnonimo(t *testing.T) {
	f := &fakeFTP{usuario: "nunca", senha: "nunca", anon: true}
	addr := novoFakeFTP(t, f)
	p := &ftpProto{addr: addr, timeout: 3 * time.Second}
	v, det, err := p.Tentar(context.Background(), "anonymous", "anonymous@ftpbrute")
	if err != nil || v != vAceito {
		t.Fatalf("anônimo não reconhecido: v=%d det=%q err=%v", v, det, err)
	}
}

func TestFTPUmaTentativaPorChamada(t *testing.T) {
	f := &fakeFTP{usuario: "a", senha: "b"}
	addr := novoFakeFTP(t, f)
	p := &ftpProto{addr: addr, timeout: 3 * time.Second}
	for i := 0; i < 5; i++ {
		p.Tentar(context.Background(), "a", "errada")
	}
	if n := atomic.LoadInt64(&f.tentativas); n != 5 {
		t.Fatalf("5 chamadas produziram %d tentativas no servidor", n)
	}
}

func TestEndereçoPASV(t *testing.T) {
	addr, err := endereçoPASV("10.0.0.1:21", "227 Entering Passive Mode (192,168,5,9,196,20)")
	if err != nil {
		t.Fatal(err)
	}
	if addr != "10.0.0.1:50196" {
		t.Fatalf("addr=%s", addr)
	}
}

type fakeSempreAceita struct{ tentativas int64 }

func (f *fakeSempreAceita) Preparar(ctx context.Context) (string, error) { return "honeypot", nil }
func (f *fakeSempreAceita) Tentar(ctx context.Context, u, p string) (veredito, string, error) {
	atomic.AddInt64(&f.tentativas, 1)
	return vAceito, "220 tudo bem", nil
}

func TestNucleoControleNegativoDerrubaServicoQueAceitaTudo(t *testing.T) {
	f := &fakeSempreAceita{}
	m, _, _ := motorTeste("127.0.0.1:1", f)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	m.stop = cancel
	m.rodar(ctx, []string{"admin"}, []string{"a", "b", "c", "d"}, 0)
	if len(m.achados) != 0 {
		t.Fatalf("serviço que aceita tudo virou credencial: %+v", m.achados)
	}
	if m.instavel == 0 {
		t.Fatal("o controle negativo não registrou instabilidade")
	}
}

func TestNucleoOrdemDaFila(t *testing.T) {
	out := make(chan tentativa, 4096)
	gerar(context.Background(), []string{"backup"}, []string{"zzz"}, false, out)
	var todas []tentativa
	for tt := range out {
		todas = append(todas, tt)
	}
	if len(todas) == 0 || todas[0] != (tentativa{"backup", "backup"}) {
		t.Fatalf("primeira tentativa deveria ser a derivada do usuário: %+v", todas[:1])
	}
	visto := map[tentativa]bool{}
	for _, tt := range todas {
		if visto[tt] {
			t.Fatalf("tentativa repetida: %+v", tt)
		}
		visto[tt] = true
	}
	if !visto[tentativa{"backup", "zzz"}] {
		t.Fatal("a senha da wordlist não foi gerada")
	}
}

func TestNucleoSprayAlternaUsuarios(t *testing.T) {
	out := make(chan tentativa, 4096)
	gerar(context.Background(), []string{"a", "b"}, []string{"w1"}, true, out)
	var comW1 []tentativa
	for tt := range out {
		if tt.senha == "w1" {
			comW1 = append(comW1, tt)
		}
	}
	if len(comW1) != 2 || comW1[0].usuario != "a" || comW1[1].usuario != "b" {
		t.Fatalf("spray não alternou usuários: %+v", comW1)
	}
}
