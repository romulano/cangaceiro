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

type fakeTelnet struct {
	usuario, senha string
	soSenha        bool
	semLogin       bool
	recusaAntes    bool
	ecoaSempre     bool
	daShell        bool
	tentativas     int64
	ln             net.Listener
	wg             sync.WaitGroup
}

func novoFakeTelnet(t *testing.T, f *fakeTelnet) string {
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

func (f *fakeTelnet) atende(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	c.Write([]byte{iac, will, optEcho, iac, will, optSGA, iac, do, optTermTy})

	lerLinha := func() (string, bool) {
		var sb strings.Builder
		for {
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			b, err := br.ReadByte()
			if err != nil {
				return sb.String(), false
			}
			if b == iac {
				cmd, err := br.ReadByte()
				if err != nil {
					return sb.String(), false
				}
				if cmd == do || cmd == dont || cmd == will || cmd == wont {
					br.ReadByte()
				}
				continue
			}
			if f.ecoaSempre {
				c.Write([]byte{b})
			}
			if b == '\n' {
				return strings.TrimRight(sb.String(), "\r"), true
			}
			if b != '\r' {
				sb.WriteByte(b)
			}
		}
	}

	if f.semLogin {
		fmt.Fprint(c, "\r\nBusyBox v1.36\r\n~ # ")
		for {
			linha, ok := lerLinha()
			if !ok {
				return
			}
			f.responde(c, linha)
		}
	}

	for {
		usuario := ""
		if !f.soSenha {
			fmt.Fprint(c, "\r\nalvo login: ")
			var ok bool
			usuario, ok = lerLinha()
			if !ok {
				return
			}
			if f.recusaAntes {
				fmt.Fprint(c, "\r\nLogin incorrect\r\n")
				continue
			}
		}
		fmt.Fprint(c, "\r\nPassword: ")
		senha, ok := lerLinha()
		if !ok {
			return
		}
		atomic.AddInt64(&f.tentativas, 1)
		if senha != f.senha || (!f.soSenha && usuario != f.usuario) {
			fmt.Fprint(c, "\r\nLogin incorrect\r\n")
			continue
		}
		fmt.Fprint(c, "\r\nBem-vindo\r\n$ ")
		for {
			linha, ok := lerLinha()
			if !ok {
				return
			}
			f.responde(c, linha)
		}
	}
}

func (f *fakeTelnet) responde(c net.Conn, linha string) {
	if !f.daShell {
		fmt.Fprint(c, "\r\n$ ")
		return
	}
	if strings.HasPrefix(linha, "echo ") {
		arg := strings.TrimPrefix(linha, "echo ")
		fmt.Fprintf(c, "\r\n%s\r\n$ ", strings.ReplaceAll(arg, `""`, ""))
		return
	}
	if strings.Contains(linha, "id") {
		fmt.Fprint(c, "\r\nuid=0(root) gid=0(root)\r\n$ ")
		return
	}
	fmt.Fprint(c, "\r\n$ ")
}

func protoTeste(addr string) *telnetProto {
	return &telnetProto{addr: addr, timeout: 5 * time.Second, espera: 1500 * time.Millisecond,
		marcaA: "TB99887", marcaB: "OKz"}
}

func TestTelnetAcertoEhProvadoPorEco(t *testing.T) {
	f := &fakeTelnet{usuario: "operador", senha: "monkey", ecoaSempre: true, daShell: true}
	p := protoTeste(novoFakeTelnet(t, f))
	if _, err := p.Preparar(context.Background()); err != nil {
		t.Fatalf("preparar: %v", err)
	}
	v, det, err := p.Tentar(context.Background(), "operador", "monkey")
	if err != nil || v != vAceito {
		t.Fatalf("senha certa não foi aceita: v=%d det=%q err=%v", v, det, err)
	}
	if !strings.Contains(det, "eco") {
		t.Fatalf("aceite sem prova de eco: %q", det)
	}
}

func TestTelnetEcoDoComandoNaoEhProva(t *testing.T) {
	f := &fakeTelnet{usuario: "operador", senha: "monkey", ecoaSempre: true, daShell: true}
	p := protoTeste(novoFakeTelnet(t, f))
	p.Preparar(context.Background())
	for _, senha := range []string{"errada", "root", "123456"} {
		v, det, err := p.Tentar(context.Background(), "operador", senha)
		if v == vAceito {
			t.Fatalf("senha errada %q virou acerto: det=%q err=%v", senha, det, err)
		}
	}
}

func TestTelnetRecusaAntesDaSenha(t *testing.T) {
	f := &fakeTelnet{usuario: "x", senha: "y", recusaAntes: true, ecoaSempre: true}
	p := protoTeste(novoFakeTelnet(t, f))
	p.Preparar(context.Background())
	v, det, _ := p.Tentar(context.Background(), "root", "qualquer")
	if v != vRecusado {
		t.Fatalf("v=%d det=%q — deveria ser recusa", v, det)
	}
}

func TestTelnetServicoQuePedeSoSenha(t *testing.T) {
	f := &fakeTelnet{senha: "cisco", soSenha: true, daShell: true}
	p := protoTeste(novoFakeTelnet(t, f))
	if _, err := p.Preparar(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !p.SoSenha {
		t.Fatal("não detectou serviço que pede só senha")
	}
	if v, det, err := p.Tentar(context.Background(), "", "cisco"); v != vAceito {
		t.Fatalf("v=%d det=%q err=%v", v, det, err)
	}
}

func TestTelnetSemAutenticacao(t *testing.T) {
	f := &fakeTelnet{semLogin: true, daShell: true, ecoaSempre: true}
	p := protoTeste(novoFakeTelnet(t, f))
	if _, err := p.Preparar(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !p.semLogin {
		t.Fatal("não detectou shell sem autenticação")
	}
}

func TestTelnetFiltraComandosIAC(t *testing.T) {
	c := &telnetConn{}
	dados := []byte{iac, will, optEcho, 'l', 'o', 'g', 'i', 'n', ':', ' ', iac, do, optTermTy}
	limpo, resposta := c.processarIAC(dados)
	if string(limpo) != "login: " {
		t.Fatalf("texto com bytes de negociação: %q", limpo)
	}
	if len(resposta) == 0 {
		t.Fatal("não respondeu à negociação — o servidor fica esperando")
	}
}

func TestTelnetUmaTentativaPorChamada(t *testing.T) {
	f := &fakeTelnet{usuario: "a", senha: "b", ecoaSempre: true}
	p := protoTeste(novoFakeTelnet(t, f))
	p.Preparar(context.Background())
	for i := 0; i < 4; i++ {
		p.Tentar(context.Background(), "a", "errada")
	}
	if n := atomic.LoadInt64(&f.tentativas); n != 4 {
		t.Fatalf("4 chamadas produziram %d tentativas no servidor", n)
	}
}

func TestLinhaComMarcaIgnoraOEcoDoComando(t *testing.T) {
	texto := "echo TB99887\"\"OKz\r\nTB99887OKz\r\n$ "
	if got := linhaComMarca(texto, "TB99887OKz"); got != "TB99887OKz" {
		t.Fatalf("got=%q", got)
	}
	so_eco := "echo TB99887\"\"OKz\r\nalvo login: "
	if got := linhaComMarca(so_eco, "TB99887OKz"); got != "" {
		t.Fatalf("eco virou prova: %q", got)
	}
}
