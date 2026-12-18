package main

import (
	"context"
	"fmt"
	"strings"
	"time"
)

type controles struct {
	Reusa       bool
	MotivoReuso string
	Respostas   int
	Assinaturas []string
	Estavel     bool
	Canon       *resposta
	ALPN        string
	FalaH2      bool
	Erro        string
}

func medirReusoEEstabilidade(ctx context.Context, a *alvo, o *opcoes, lim *limitador, n int) *controles {
	c := &controles{}
	alpn := []string{"http/1.1"}
	if !o.forcaH1 {
		alpn = []string{"http/1.1", "h2"}
	}
	cx, err := discar(ctx, a, o, alpn)
	if err != nil {
		c.Erro, c.MotivoReuso = err.Error(), "a conexão nem chegou a abrir: "+err.Error()
		return c
	}
	defer cx.fechar()
	c.ALPN = cx.alpn
	c.FalaH2 = cx.alpn == "h2"
	if c.FalaH2 {
		cx.fechar()
		cx, err = discar(ctx, a, o, []string{"http/1.1"})
		if err != nil {
			c.Erro, c.MotivoReuso = err.Error(), "a conexão em HTTP/1.1 não abriu: "+err.Error()
			return c
		}
		defer cx.fechar()
	}
	for i := 0; i < n; i++ {
		if err := lim.esperar(ctx); err != nil {
			break
		}
		req := requisicaoCanonica(a, o, fmt.Sprintf("c%d", i+1))
		if err := cx.escrever(req, o.timeout); err != nil {
			c.MotivoReuso = "escrita na requisição " + fmt.Sprint(i+1) + ": " + err.Error()
			break
		}
		r, err := cx.ler(o.timeout, o.maxCorpo, false)
		if err != nil && r == nil {
			c.MotivoReuso = fmt.Sprintf("requisição %d sem resposta: %v", i+1, err)
			break
		}
		lim.observar(r)
		c.Respostas++
		c.Assinaturas = append(c.Assinaturas, r.assinatura())
		if c.Canon == nil {
			c.Canon = r
		}
		if r.Fecha {
			c.MotivoReuso = fmt.Sprintf("a borda respondeu Connection: close na requisição %d", i+1)
			break
		}
		if r.Enquadr == "eof" {
			c.MotivoReuso = fmt.Sprintf("a resposta %d não tem Content-Length nem chunked: o fim dela é o fim da conexão", i+1)
			break
		}
	}
	c.Reusa = c.Respostas >= 2
	if c.Reusa && c.MotivoReuso == "" {
		c.MotivoReuso = fmt.Sprintf("%d respostas no mesmo socket, todas com enquadramento explícito", c.Respostas)
	}
	c.Estavel = len(c.Assinaturas) >= 2
	for i := 1; i < len(c.Assinaturas); i++ {
		if c.Assinaturas[i] != c.Assinaturas[0] {
			c.Estavel = false
		}
	}
	if c.Respostas == 0 && c.MotivoReuso == "" {
		c.MotivoReuso = "nenhuma resposta chegou dentro do timeout"
	}
	return c
}

func controlePositivo(ctx context.Context, a *alvo, o *opcoes, lim *limitador, nonce, metodo string, corpoN int) (*resposta, error) {
	if err := lim.esperar(ctx); err != nil {
		return nil, err
	}
	cx, err := discar(ctx, a, o, []string{"http/1.1"})
	if err != nil {
		return nil, err
	}
	defer cx.fechar()
	if err := cx.escrever(requisicaoNonce(a, o, nonce, metodo, corpoN), o.timeout); err != nil {
		return nil, err
	}
	r, err := cx.ler(o.timeout, o.maxCorpo, false)
	if r != nil {
		lim.observar(r)
	}
	return r, err
}

func (c *controles) avisoALPN(o *opcoes) string {
	if c.ALPN == "" {
		return ""
	}
	if c.ALPN == "h2" && o.forcaH1 {
		return "o ALPN do alvo negocia h2 e a medição foi feita em HTTP/1.1 (-http1): " +
			"um alvo que só dessincroniza no DOWNGRADE de h2 sai daqui como falso negativo"
	}
	if c.ALPN == "h2" && len(catalogoH2(o)) == 0 {
		return "o ALPN do alvo negocia h2 e nenhuma variante h2 foi selecionada: " +
			"as classes de downgrade (h2.cl, h2.te, h2.crlf) NÃO foram testadas"
	}
	return ""
}

func (c *controles) texto() string {
	var b strings.Builder
	fmt.Fprintf(&b, "reuso de conexão : ")
	if c.Reusa {
		fmt.Fprintf(&b, "sim — %s\n", c.MotivoReuso)
	} else {
		fmt.Fprintf(&b, "NÃO — %s\n", c.MotivoReuso)
	}
	fmt.Fprintf(&b, "GET canônico     : ")
	if len(c.Assinaturas) == 0 {
		fmt.Fprintf(&b, "não medido — nenhuma resposta completa chegou\n")
	} else if len(c.Assinaturas) == 1 {
		fmt.Fprintf(&b, "1 leitura só (%s) — a conexão caiu antes da segunda; estabilidade não medida\n",
			c.Assinaturas[0])
	} else if c.Estavel {
		fmt.Fprintf(&b, "estável em %d leituras (%s)\n", len(c.Assinaturas), c.Assinaturas[0])
	} else {
		fmt.Fprintf(&b, "INSTÁVEL entre rodadas (%s) — o oráculo diferencial não vale\n",
			strings.Join(c.Assinaturas, " ≠ "))
	}
	proto := c.ALPN
	if proto == "" {
		proto = "sem TLS (texto claro, HTTP/1.1)"
	}
	fmt.Fprintf(&b, "ALPN negociado   : %s\n", proto)
	return b.String()
}

func mediana(ds []time.Duration) time.Duration {
	if len(ds) == 0 {
		return 0
	}
	c := append([]time.Duration(nil), ds...)
	for i := 1; i < len(c); i++ {
		for j := i; j > 0 && c[j] < c[j-1]; j-- {
			c[j], c[j-1] = c[j-1], c[j]
		}
	}
	return c[len(c)/2]
}

func maxDur(ds []time.Duration) time.Duration {
	var m time.Duration
	for _, d := range ds {
		if d > m {
			m = d
		}
	}
	return m
}
