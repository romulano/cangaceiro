package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"
)

const (
	iac  = 255
	dont = 254
	do   = 253
	wont = 252
	will = 251
	sb   = 250
	se   = 240
)

const (
	optEcho   = 1
	optSGA    = 3
	optTermTy = 24
)

type telnetConn struct {
	c   net.Conn
	to  time.Duration
	buf []byte
}

func discarTelnet(ctx context.Context, addr string, timeout time.Duration) (*telnetConn, error) {
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return &telnetConn{c: c, to: timeout}, nil
}

func (t *telnetConn) Close() {
	if t.c != nil {
		t.c.Close()
	}
}

func (t *telnetConn) lerAte(padrao *regexp.Regexp, limite time.Duration) (string, bool, error) {
	fim := time.Now().Add(limite)
	var texto []byte
	tmp := make([]byte, 4096)
	for time.Now().Before(fim) {
		t.c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, err := t.c.Read(tmp)
		if n > 0 {
			limpo, resposta := t.processarIAC(tmp[:n])
			if len(resposta) > 0 {
				t.c.SetWriteDeadline(time.Now().Add(t.to))
				t.c.Write(resposta)
			}
			texto = append(texto, limpo...)
			if padrao != nil && padrao.Match(texto) {
				return string(texto), true, nil
			}
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if padrao == nil && len(texto) > 0 {
					return string(texto), true, nil
				}
				continue
			}
			return string(texto), false, err
		}
	}
	return string(texto), false, nil
}

func (t *telnetConn) processarIAC(dados []byte) (limpo, resposta []byte) {
	t.buf = append(t.buf, dados...)
	for len(t.buf) > 0 {
		i := bytes.IndexByte(t.buf, iac)
		if i < 0 {
			limpo = append(limpo, t.buf...)
			t.buf = nil
			break
		}
		limpo = append(limpo, t.buf[:i]...)
		resto := t.buf[i:]
		if len(resto) < 2 {
			t.buf = resto
			break
		}
		switch resto[1] {
		case iac:
			limpo = append(limpo, iac)
			t.buf = resto[2:]
		case do, dont, will, wont:
			if len(resto) < 3 {
				t.buf = resto
				return limpo, resposta
			}
			cmd, opt := resto[1], resto[2]
			resposta = append(resposta, respostaOpcao(cmd, opt)...)
			t.buf = resto[3:]
		case sb:
			j := bytes.Index(resto, []byte{iac, se})
			if j < 0 {
				t.buf = resto
				return limpo, resposta
			}
			t.buf = resto[j+2:]
		default:
			t.buf = resto[2:]
		}
	}
	return limpo, resposta
}

func respostaOpcao(cmd, opt byte) []byte {
	switch cmd {
	case do:
		if opt == optSGA || opt == optTermTy {
			return []byte{iac, will, opt}
		}
		return []byte{iac, wont, opt}
	case will:
		if opt == optEcho || opt == optSGA {
			return []byte{iac, do, opt}
		}
		return []byte{iac, dont, opt}
	}
	return nil
}

func (t *telnetConn) escrever(s string) error {
	t.c.SetWriteDeadline(time.Now().Add(t.to))
	_, err := t.c.Write([]byte(s))
	return err
}

var (
	rePromptUsuario = regexp.MustCompile(`(?i)(login|username|user name|usuário|usuario|user)\s*:\s*$|(?i)(login|username|usuário|usuario)\s*:`)
	rePromptSenha   = regexp.MustCompile(`(?i)(password|senha|contraseña|pass)\s*:`)
	rePromptShell   = regexp.MustCompile(`(?m)[\$#>%]\s*$`)
	reFalhaTexto    = regexp.MustCompile(`(?i)login incorrect|incorrect|invalid|failed|denied|inválid|incorret|negad|authentication failure|bad password`)
)

type telnetProto struct {
	addr    string
	timeout time.Duration
	espera  time.Duration

	Banner   string
	SoSenha  bool
	marcaA   string
	marcaB   string
	semLogin bool
}

func (p *telnetProto) Preparar(ctx context.Context) (string, error) {
	c, err := discarTelnet(ctx, p.addr, p.timeout)
	if err != nil {
		return "", err
	}
	defer c.Close()
	texto, _, err := c.lerAte(rePromptUsuario, p.espera)
	if err != nil && texto == "" {
		return "", err
	}
	p.Banner = resumo(texto)
	switch {
	case rePromptUsuario.MatchString(texto):
		p.SoSenha = false
	case rePromptSenha.MatchString(texto):
		p.SoSenha = true
	case rePromptShell.MatchString(texto):
		p.semLogin = true
	}
	desc := "telnet — " + p.Banner
	if p.SoSenha {
		desc += " (pede só senha)"
	}
	if p.semLogin {
		desc += " (SEM AUTENTICAÇÃO: caiu direto numa shell)"
	}
	return desc, nil
}

func (p *telnetProto) Tentar(ctx context.Context, usuario, senha string) (veredito, string, error) {
	c, err := discarTelnet(ctx, p.addr, p.timeout)
	if err != nil {
		return vIndefinido, "", err
	}
	defer c.Close()

	texto, _, err := c.lerAte(rePromptUsuario, p.espera)
	if err != nil && texto == "" {
		return vIndefinido, "", err
	}
	if !p.SoSenha {
		if !rePromptUsuario.MatchString(texto) && !rePromptSenha.MatchString(texto) {
			if strings.TrimSpace(texto) == "" {
				return vIndefinido, resumo(texto), fmt.Errorf("sem prompt")
			}
		}
		if err := c.escrever(usuario + "\r\n"); err != nil {
			return vIndefinido, "", err
		}
		texto, _, err = c.lerAte(rePromptSenha, p.espera)
		if err != nil && texto == "" {
			return vIndefinido, "", err
		}
		if !rePromptSenha.MatchString(texto) && reFalhaTexto.MatchString(texto) {
			return vRecusado, resumo(texto), nil
		}
	}
	if err := c.escrever(senha + "\r\n"); err != nil {
		return vIndefinido, "", err
	}

	resp, _, _ := c.lerAte(nil, p.espera)
	if reFalhaTexto.MatchString(resp) {
		return vRecusado, resumo(resp), nil
	}
	if strings.Contains(strings.ToLower(resp), "too many") ||
		strings.Contains(strings.ToLower(resp), "max") && strings.Contains(strings.ToLower(resp), "session") {
		return vBloqueado, resumo(resp), nil
	}

	marca := p.marcaA + p.marcaB
	if err := c.escrever(`echo ` + p.marcaA + `""` + p.marcaB + "\r\n"); err != nil {
		return vIndefinido, resumo(resp), nil
	}
	prova, _, _ := c.lerAte(regexp.MustCompile(regexp.QuoteMeta(marca)), p.espera)
	if linha := linhaComMarca(prova, marca); linha != "" && !reFalhaTexto.MatchString(prova) {
		return vAceito, "shell confirmada por eco: " + resumo(linha), nil
	}
	if rePromptUsuario.MatchString(resp) || rePromptSenha.MatchString(resp) {
		return vRecusado, "voltou ao prompt de login", nil
	}
	if rePromptShell.MatchString(resp) {
		return vAceito, "prompt de shell (o eco não voltou: CLI restrita?): " + resumo(resp), nil
	}
	return vRecusado, resumo(resp), nil
}

func (p *telnetProto) executar(ctx context.Context, usuario, senha, cmd string) (string, error) {
	c, err := discarTelnet(ctx, p.addr, p.timeout)
	if err != nil {
		return "", err
	}
	defer c.Close()
	if _, _, err := c.lerAte(rePromptUsuario, p.espera); err != nil {
		return "", err
	}
	if !p.SoSenha {
		if err := c.escrever(usuario + "\r\n"); err != nil {
			return "", err
		}
		if _, _, err := c.lerAte(rePromptSenha, p.espera); err != nil {
			return "", err
		}
	}
	if err := c.escrever(senha + "\r\n"); err != nil {
		return "", err
	}
	c.lerAte(nil, p.espera)
	if err := c.escrever(cmd + "\r\n"); err != nil {
		return "", err
	}
	saida, _, _ := c.lerAte(nil, p.espera)
	return saida, nil
}

func linhaComMarca(texto, marca string) string {
	for _, l := range strings.Split(strings.ReplaceAll(texto, "\r", ""), "\n") {
		if strings.Contains(l, marca) && !strings.Contains(l, `""`) && !strings.Contains(l, "echo") {
			return strings.TrimSpace(l)
		}
	}
	return ""
}

func resumo(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	campos := strings.Fields(strings.ReplaceAll(s, "\n", " "))
	j := strings.Join(campos, " ")
	if len(j) > 160 {
		j = j[:160] + "…"
	}
	return j
}

func ultimaLinha(s string) string {
	linhas := strings.Split(strings.TrimRight(strings.ReplaceAll(s, "\r", ""), "\n"), "\n")
	for i := len(linhas) - 1; i >= 0; i-- {
		if strings.TrimSpace(linhas[i]) != "" {
			return linhas[i]
		}
	}
	return ""
}
