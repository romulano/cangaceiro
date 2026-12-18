package main

import (
	"os"
	"time"
)

const delimitadorSenha = "PRIVESC_SENHA_EOF"

func argvSeguro(argv []string) []string {
	fora := make([]string, len(argv))
	copy(fora, argv)
	return fora
}

func (c *coletor) prepararSenha() {
	if !temBin("sudo") {
		c.avisar("sudo ausente no alvo: a senha só será usada no su root")
		return
	}
	if dir := escolherDirExec("as" + novaTag()); dir != "" && c.senha != delimitadorSenha {
		p := dir + "/.a" + novaTag()
		script := "#!/bin/sh\ncat <<'" + delimitadorSenha + "'\n" + c.senha + "\n" + delimitadorSenha + "\n"
		if os.WriteFile(p, []byte(script), 0o700) == nil {
			c.askpass = p
			os.Setenv("SUDO_ASKPASS", p)
		}
	}

	if c.askpass != "" {
		if _, ok := run("sudo", "-A", "-l"); ok {
			c.modoSenha = true
			c.avisar("senha validada: sudo -A (askpass) disponível")
			return
		}
		os.Remove(c.askpass)
		os.Unsetenv("SUDO_ASKPASS")
		c.askpass = ""
	}
	if _, ok := rodar(10*time.Second, c.senha+"\n", "sudo", "-S", "-l"); ok {
		c.modoSenha = true
		c.avisar("senha validada: sudo -S (senha pelo stdin)")
		return
	}
	c.avisar("a senha não abriu o sudo (senha errada, ou este usuário não usa sudo) — " +
		"ela ainda será tentada no su root; nenhum vetor de sudo vai repeti-la, para não trancar a conta")
}

func (c *coletor) encerrarSenha() {
	if c.askpass != "" {
		os.Remove(c.askpass)
	}
}

func prefixoSudo(c *coletor, extra ...string) []string {
	base := []string{"sudo", "-n"}
	if c != nil && c.modoSenha {
		if c.askpass != "" {
			base = []string{"sudo", "-A"}
		} else {
			base = []string{"sudo", "-S"}
		}
	}
	return append(base, extra...)
}

func entradaSudo(c *coletor) string {
	if c != nil && c.modoSenha && c.askpass == "" {
		return c.senha + "\n"
	}
	return ""
}

func (c *coletor) avisar(msg string) {
	if jsonOut {
		emit("log", ev{"msg": msg, "lvl": "info"})
		return
	}
	os.Stderr.WriteString("[senha] " + msg + "\n")
}
