package main

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

const ajudaControle = "comandos: send <id> <base64> | sessoes | upgrade <id> | kill <id>"

func (l *listener) servirControle(caminho string) error {
	os.Remove(caminho)
	ln, err := net.Listen("unix", caminho)
	if err != nil {
		return err
	}
	if err := os.Chmod(caminho, 0o600); err != nil {
		ln.Close()
		return err
	}
	go func() {
		defer os.Remove(caminho)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go l.atenderControle(c)
		}
	}()
	return nil
}

func (l *listener) atenderControle(c net.Conn) {
	defer c.Close()
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		if _, err := c.Write([]byte(l.comandoDeControle(strings.TrimSpace(sc.Text())))); err != nil {
			return
		}
	}
}

func (l *listener) comandoDeControle(linha string) string {
	campos := strings.Fields(linha)
	if len(campos) == 0 {
		return "erro: linha vazia\n"
	}
	switch campos[0] {
	case "sessoes", "list":
		return l.listarParaControle()

	case "send":
		if len(campos) < 3 {
			return "erro: uso: send <id> <base64>\n"
		}
		s, resp := l.sessaoDoControle(campos[1])
		if s == nil {
			return resp
		}
		bruto, err := base64.StdEncoding.DecodeString(campos[2])
		if err != nil {
			return "erro: base64 inválido: " + err.Error() + "\n"
		}
		cmd := strings.TrimRight(string(bruto), "\n") + "\n"
		s.write([]byte(cmd))
		emit("log", ev{"msg": "controle: comando enviado à sessão " + campos[1], "lvl": "info"})
		return "ok\n"

	case "upgrade":
		if len(campos) < 2 {
			return "erro: uso: upgrade <id>\n"
		}
		s, resp := l.sessaoDoControle(campos[1])
		if s == nil {
			return resp
		}
		s.write([]byte(ptyUpgradeCmd()))
		return "ok\n"

	case "kill":
		if len(campos) < 2 {
			return "erro: uso: kill <id>\n"
		}
		s, resp := l.sessaoDoControle(campos[1])
		if s == nil {
			return resp
		}
		s.close()
		return "ok\n"

	case "help", "?":
		return ajudaControle + "\n"
	}
	return "erro: comando desconhecido: " + campos[0] + " (" + ajudaControle + ")\n"
}

func (l *listener) sessaoDoControle(idTexto string) (*session, string) {
	id, err := strconv.Atoi(idTexto)
	if err != nil {
		return nil, "erro: id inválido: " + idTexto + "\n"
	}
	l.mu.Lock()
	s := l.sessions[id]
	l.mu.Unlock()
	if s == nil {
		return nil, "erro: sessão " + idTexto + " não existe\n"
	}
	return s, ""
}

func (l *listener) listarParaControle() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var b strings.Builder
	for id, s := range l.sessions {
		logPath := ""
		if s.logFile != nil {
			logPath = s.logFile.Name()
		}
		fmt.Fprintf(&b, "%d %s %s\n", id, s.remote, logPath)
	}
	b.WriteString(".\n")
	return b.String()
}
