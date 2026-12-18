package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"aclbypass/rawreq"
)

type perdaFio struct {
	Nome     string
	Esperado string
	Saiu     string
}

func ecoFio() (net.Listener, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				linha, err := br.ReadString('\n')
				if err != nil {
					return
				}
				linha = strings.TrimRight(linha, "\r\n")
				cl := 0
				for {
					l, err := br.ReadString('\n')
					if err != nil {
						break
					}
					l = strings.TrimRight(l, "\r\n")
					if l == "" {
						break
					}
					if k, v, ok := strings.Cut(l, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "Content-Length") {
						cl, _ = strconv.Atoi(strings.TrimSpace(v))
					}
				}
				if cl > 0 {
					_, _ = io.CopyN(io.Discard, br, int64(cl))
				}
				fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nX-Fio: %s\r\nContent-Length: 0\r\n\r\n",
					base64.StdEncoding.EncodeToString([]byte(linha)))
			}(c)
		}
	}()
	return ln, nil
}

func autotesteFio(ctx context.Context, cat []Mut, a Alvo, inj Injecao, o opcoes) (map[string]string, []perdaFio, error) {
	ln, err := ecoFio()
	if err != nil {
		return nil, nil, err
	}
	defer ln.Close()
	cli := &rawreq.Cliente{Timeout: 3 * time.Second, MaxCorpo: 4096}
	saiu := map[string]string{}
	var perdidas []perdaFio
	for _, m := range cat {
		p := Montar(a, inj, m)
		esperado := p.LinhaCru()
		r, err := cli.Fazer(ctx, ln.Addr().String(), false, "", p)
		if err != nil {
			perdidas = append(perdidas, perdaFio{m.Nome, esperado, "erro: " + err.Error()})
			continue
		}
		b, err := base64.StdEncoding.DecodeString(r.Get("X-Fio"))
		if err != nil {
			perdidas = append(perdidas, perdaFio{m.Nome, esperado, "eco ilegível"})
			continue
		}
		saiu[m.Nome] = string(b)
		if string(b) != esperado {
			perdidas = append(perdidas, perdaFio{m.Nome, esperado, string(b)})
		}
	}
	return saiu, perdidas, nil
}

func imprimirFio(cat []Mut, saiu map[string]string, perdidas []perdaFio) {
	ruim := map[string]bool{}
	for _, p := range perdidas {
		ruim[p.Nome] = true
	}
	if !jsonOut {
		fmt.Printf("autoteste de fio — as %d request-lines LITERAIS que sairiam do socket\n\n", len(cat))
		for _, m := range cat {
			marca := " "
			if ruim[m.Nome] {
				marca = "!"
			}
			fmt.Printf("%s %-38s %s\n", marca, m.Nome, saiu[m.Nome])
		}
		fmt.Println()
		fmt.Printf("fio    : %d/%d mutações chegaram byte a byte ao socket\n", len(cat)-len(perdidas), len(cat))
	}
	for _, m := range cat {
		emit("aclmut", evt{"familia": m.Familia, "mut": m.Nome, "req_line": escapar(saiu[m.Nome]),
			"veredito": map[bool]string{true: vPerdida, false: "fio-ok"}[ruim[m.Nome]]})
	}
	if len(perdidas) > 0 {
		relatarPerdaFio(perdidas)
	}
}

func relatarPerdaFio(perdidas []perdaFio) {
	var b strings.Builder
	fmt.Fprintf(&b, "FIO FALHOU: %d mutações foram normalizadas ANTES de sair da máquina —\n", len(perdidas))
	for i, p := range perdidas {
		if i == 3 {
			fmt.Fprintf(&b, "        [+%d]\n", len(perdidas)-3)
			break
		}
		fmt.Fprintf(&b, "        %-28s saiu como %s  (esperado %s)\n", p.Nome, p.Saiu, p.Esperado)
	}
	b.WriteString("        Estas mutações NÃO foram testadas e foram removidas da corrida.\n")
	b.WriteString("        Causa provável: proxy no caminho reescrevendo a request-line, ou uma\n")
	b.WriteString("        cópia do pacote rawreq/ que voltou a usar net/http.\n")
	fmt.Fprint(os.Stderr, b.String())
	emit("aclctl", evt{"tipo": "fio", "ok": false, "perdidas": len(perdidas), "msg": b.String()})
}

func escapar(s string) string {
	r := strings.NewReplacer("\r", `\r`, "\n", `\n`, "\t", `\t`)
	return r.Replace(s)
}
