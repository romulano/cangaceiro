package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type divergencia struct {
	Ferramenta string
	Fonte      string
	Esperado   string
	Motivo     string
}

func conferirCatalogo(raiz string, saida io.Writer) int {
	assinaturas := Assinaturas()
	var divs []divergencia
	conferidas, semFonte := 0, 0

	checar := func(ferr, fonte, esperado, rotulo string) {
		if fonte == "" {
			semFonte++
			return
		}
		arq, linha, err := partirFonte(fonte)
		if err != nil {
			divs = append(divs, divergencia{ferr, fonte, esperado, err.Error()})
			return
		}
		caminho := filepath.Join(raiz, arq)
		b, err := os.ReadFile(caminho)
		if err != nil {
			divs = append(divs, divergencia{ferr, fonte, esperado,
				"o arquivo citado não existe mais: " + err.Error()})
			return
		}
		linhas := strings.Split(string(b), "\n")
		conferidas++
		if linha >= 1 && linha <= len(linhas) && emLiteral(linhas[linha-1], esperado) {
			return
		}
		if onde := primeiraLinhaComLiteral(linhas, esperado); onde > 0 {
			divs = append(divs, divergencia{ferr, fonte, esperado,
				"ainda existe no arquivo, mas na linha " + strconv.Itoa(onde) +
					" — corrija o número em catalogo.go"})
			return
		}
		divs = append(divs, divergencia{ferr, fonte, esperado,
			"NÃO existe mais neste arquivo: a regra gerada procuraria algo que a ferramenta não manda"})
	}

	for _, a := range assinaturas {
		for _, ua := range a.UA {
			esperado := ua
			if a.ChecarUA != "" {
				esperado = a.ChecarUA
			}
			checar(a.Ferramenta, a.Fonte, esperado, "user-agent")
		}
		for _, m := range a.Marcas {
			if alvo := m.OQueChecar(); alvo != "" {
				checar(a.Ferramenta, m.Fonte, alvo, "marca")
			}
		}
	}

	fmt.Fprintf(saida, "catálogo de detecção: %d assinatura(s), %d afirmação(ões) conferida(s) contra o fonte\n",
		len(assinaturas), conferidas)
	if semFonte > 0 {
		fmt.Fprintf(saida, "  %d afirmação(ões) sem fonte declarada (não conferíveis)\n", semFonte)
	}
	if len(divs) == 0 {
		fmt.Fprintf(saida, "  tudo casa.\n")
		return 0
	}
	fmt.Fprintf(saida, "\n%d DIVERGÊNCIA(S) — o pacote gerado agora teria regra que não casa:\n\n", len(divs))
	for _, d := range divs {
		fmt.Fprintf(saida, "  %-14s %s\n", d.Ferramenta, d.Fonte)
		fmt.Fprintf(saida, "    esperava encontrar: %q\n", d.Esperado)
		fmt.Fprintf(saida, "    %s\n\n", d.Motivo)
	}
	return 1
}

func emLiteral(linha, esperado string) bool {
	dentro := false
	var buf strings.Builder
	for i := 0; i < len(linha); i++ {
		c := linha[i]
		if c == '\\' && dentro && i+1 < len(linha) {
			buf.WriteByte(linha[i+1])
			i++
			continue
		}
		if c == '"' {
			if dentro && strings.Contains(buf.String(), esperado) {
				return true
			}
			dentro = !dentro
			buf.Reset()
			continue
		}
		if dentro {
			buf.WriteByte(c)
		}
	}
	if i := strings.IndexByte(linha, '`'); i >= 0 {
		if j := strings.IndexByte(linha[i+1:], '`'); j >= 0 {
			return strings.Contains(linha[i+1:i+1+j], esperado)
		}
	}
	return false
}

func primeiraLinhaComLiteral(linhas []string, esperado string) int {
	for i, l := range linhas {
		if emLiteral(l, esperado) {
			return i + 1
		}
	}
	return 0
}

func partirFonte(fonte string) (string, int, error) {
	i := strings.LastIndex(fonte, ":")
	if i < 0 {
		return "", 0, fmt.Errorf("fonte %q não está no formato arquivo:linha", fonte)
	}
	n, err := strconv.Atoi(fonte[i+1:])
	if err != nil {
		return "", 0, fmt.Errorf("fonte %q: %q não é número de linha", fonte, fonte[i+1:])
	}
	return fonte[:i], n, nil
}
