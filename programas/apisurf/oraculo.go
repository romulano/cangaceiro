package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

type controles struct {
	C1Rodou    bool
	C1OK       bool
	C1Motivo   string
	C1Classe   [2]string
	C1Status   [2]int
	C1Rota     string
	C1Resp     [2]resposta
	C2Rodou    bool
	C2Oraculo  bool
	C2Motivo   string
	C2Digests  [2]string
	C2Acao     string
	C2Identico string
	C3         map[string]*baselinePrefixo
}

type baselinePrefixo struct {
	Prefixo  string
	Amostras []resposta
	Caminhos []string
	TemOrac  bool
	Motivo   string
	Rotas    []string
}

func novoControles() *controles {
	return &controles{C3: map[string]*baselinePrefixo{}}
}

func hexAleatorio(n int) string {
	b := make([]byte, n/2)
	if _, err := rand.Read(b); err != nil {
		for i := range b {
			b[i] = byte(i * 7)
		}
	}
	return hex.EncodeToString(b)
}

func medirC1(ctx context.Context, cl *cliente, base, rota string, c *controles) {
	c.C1Rodou = true
	c.C1Rota = rota
	var leituras [2]leituraFlight
	for i := 0; i < 2; i++ {
		id := hexAleatorio(40)
		r, l := invocarAcao(ctx, cl, base, rota, id, "[]", nil)
		c.C1Resp[i], leituras[i] = r, l
		c.C1Classe[i], c.C1Status[i] = l.Classe, r.Status
	}
	switch {
	case leituras[0].Classe == classErroRede || leituras[1].Classe == classErroRede:
		c.C1Motivo = "erro de rede ao medir o id inventado: " + leituras[0].Amostra + " / " + leituras[1].Amostra
	case leituras[0].Classe == classDado || leituras[1].Classe == classDado:
		c.C1Motivo = fmt.Sprintf("um id de ação INVENTADO devolveu DADO (%d, classe %s). "+
			"Não há discriminador entre ação real e id qualquer", c.C1Status[0], leituras[0].Classe)
	case leituras[0].Classe == classDigest || leituras[1].Classe == classDigest:
		c.C1Motivo = fmt.Sprintf("um id de ação INVENTADO respondeu %d com digest %s. "+
			"Não há discriminador entre ação real e id qualquer — toda invocação daqui em diante seria ruído",
			c.C1Status[0], naoVazio(leituras[0].Digest, leituras[1].Digest))
	case leituras[0].Classe != leituras[1].Classe:
		c.C1Motivo = fmt.Sprintf("dois ids inventados responderam DIFERENTE (%s × %s): "+
			"o \"não\" do alvo não é estável", leituras[0].Classe, leituras[1].Classe)
	case !mesmaCara(c.C1Resp[0], c.C1Resp[1]):
		c.C1Motivo = fmt.Sprintf("dois ids inventados responderam com corpos diferentes "+
			"(%s × %s): o \"não\" do alvo não é estável", c.C1Resp[0].Sim, c.C1Resp[1].Sim)
	default:
		c.C1OK = true
	}
}

func (c *controles) textoC1() string {
	if !c.C1Rodou {
		return "C1 id inventado    : NÃO MEDIDO"
	}
	forma := fmt.Sprintf("%d com corpo não-flight (rota estaticamente pré-renderizada)", c.C1Status[0])
	if reNaoAchou.MatchString(c.C1Resp[0].Corpo) {
		forma = fmt.Sprintf("%d \"Server action not found.\"", c.C1Status[0])
	}
	if c.C1OK {
		return fmt.Sprintf("C1 id inventado    : OK — 2 ids de 40 hex aleatórios em %s deram %s, sim=%s nos dois",
			c.C1Rota, forma, c.C1Resp[0].Sim)
	}
	return "C1 id inventado    : FALHOU — " + c.C1Motivo
}

func medirC2(ctx context.Context, cl *cliente, base string, a *Acao, ident []hdrKV, c *controles) {
	if a == nil {
		c.C2Motivo = "nenhuma ação com argumento de objeto foi minerada — o digest não pôde ser testado como oráculo e por isso fica RECUSADO por padrão"
		return
	}
	c.C2Rodou = true
	c.C2Acao = a.rotulo()
	for i := 0; i < 2; i++ {
		arg := fmt.Sprintf(`[{"id":"%s-%s-4%s-8%s-%s"}]`,
			hexAleatorio(8), hexAleatorio(4), hexAleatorio(3), hexAleatorio(3), hexAleatorio(12))
		_, l := invocarAcao(ctx, cl, base, a.Rota, a.ID, arg, nil)
		c.C2Digests[i] = l.Digest
	}
	switch {
	case c.C2Digests[0] == "" || c.C2Digests[1] == "":
		c.C2Oraculo = false
		c.C2Motivo = "a ação não devolveu digest para argumento inexistente; sem medição, o digest fica RECUSADO como oráculo"
	case c.C2Digests[0] != c.C2Digests[1]:
		c.C2Oraculo = false
		c.C2Motivo = fmt.Sprintf("digests DIFERENTES para dois argumentos inexistentes (%s × %s): "+
			"é hash de mensagem que contém o id — varia por id, não por classe de erro",
			c.C2Digests[0], c.C2Digests[1])
	default:
		c.C2Oraculo = true
		c.C2Motivo = fmt.Sprintf("digests IGUAIS para dois argumentos inexistentes (%s): "+
			"o digest é da CLASSE do erro. Ainda assim não fecha achado sozinho — exige corpo com dado",
			c.C2Digests[0])
	}
	if len(ident) > 0 {
		mesmo := fmt.Sprintf(`[{"id":"00000000-0000-4000-8000-000000000000"}]`)
		_, l1 := invocarAcao(ctx, cl, base, a.Rota, a.ID, mesmo, nil)
		_, l2 := invocarAcao(ctx, cl, base, a.Rota, a.ID, mesmo, ident)
		switch {
		case l1.Digest == "" || l2.Digest == "":
			c.C2Identico = "não medido (sem digest nas duas identidades)"
		case l1.Digest == l2.Digest:
			c.C2Identico = "mesmo argumento inexistente por 2 identidades -> MESMO digest (" + l1.Digest + "): confirma que o digest é do id, não da identidade"
		default:
			c.C2Identico = "mesmo argumento inexistente por 2 identidades -> digests DIFERENTES (" + l1.Digest + " × " + l2.Digest + ")"
		}
	}
}

func (c *controles) textoC2() string {
	if !c.C2Rodou {
		return "C2 digest/oráculo  : NÃO MEDIDO — " + c.C2Motivo
	}
	pre := "digest REPROVADO como oráculo"
	if c.C2Oraculo {
		pre = "digest ACEITO como pista (nunca como prova sozinha)"
	}
	s := "C2 digest/oráculo  : " + pre + " — ação " + c.C2Acao + "; " + c.C2Motivo
	if c.C2Identico != "" {
		s += "\n                     " + c.C2Identico
	}
	return s
}

const impossiveisPorPrefixo = 3

func prefixoDe(caminho string) string {
	c := strings.TrimLeft(caminho, "/")
	if i := strings.IndexByte(c, '/'); i >= 0 {
		c = c[:i]
	}
	if c == "" || strings.Contains(c, "{") {
		return "/"
	}
	return "/" + c + "/"
}

func medirC3(ctx context.Context, cl *cliente, base, prefixo string, c *controles) *baselinePrefixo {
	if b, ok := c.C3[prefixo]; ok {
		return b
	}
	b := &baselinePrefixo{Prefixo: prefixo}
	for i := 0; i < impossiveisPorPrefixo; i++ {
		p := strings.TrimRight(prefixo, "/") + "/" + hexAleatorio(32)
		r := cl.fazer(ctx, "GET", juntarURL(base, p), nil, "")
		b.Caminhos = append(b.Caminhos, p)
		b.Amostras = append(b.Amostras, r)
	}
	todosOK := true
	iguais := true
	for i, r := range b.Amostras {
		if r.Err != nil {
			b.Motivo = "erro de rede ao medir o caminho impossível: " + r.Err.Error()
			c.C3[prefixo] = b
			return b
		}
		if r.Status < 200 || r.Status >= 300 {
			todosOK = false
		}
		if i > 0 && !mesmaCara(b.Amostras[0], r) {
			iguais = false
		}
	}
	switch {
	case !iguais:
		b.TemOrac = !todosOK
		if !b.TemOrac {
			b.Motivo = fmt.Sprintf("três caminhos impossíveis responderam 2xx com corpos diferentes entre si "+
				"(sim %s, %s, %s): nem status nem corpo distinguem rota viva de rota morta",
				b.Amostras[0].Sim, b.Amostras[1].Sim, b.Amostras[2].Sim)
		}
	case todosOK:
		b.Motivo = fmt.Sprintf("três caminhos impossíveis responderam %d, mesmo title %q e mesmo simhash %s "+
			"das rotas conhecidas. Nada aqui distingue rota viva de rota morta",
			b.Amostras[0].Status, b.Amostras[0].Title, b.Amostras[0].Sim)
	default:
		b.TemOrac = true
	}
	c.C3[prefixo] = b
	return b
}

func (b *baselinePrefixo) texto() string {
	if len(b.Amostras) == 0 {
		return "C3 " + b.Prefixo + " : NÃO MEDIDO"
	}
	r := b.Amostras[0]
	if b.TemOrac {
		return fmt.Sprintf("C3 404-falso %-10s: OK — 3 impossíveis deram %d, %dB, sim=%s (é assim que é um \"não\")",
			b.Prefixo, r.Status, r.Len, r.Sim)
	}
	return fmt.Sprintf("C3 404-falso %-10s: SEM ORÁCULO — %s", b.Prefixo, b.Motivo)
}

func parar(o *opcoes, msg string) {
	if jsonOut {
		fmt.Fprintln(os.Stderr, "PARANDO: "+msg)
	} else {
		fmt.Println("PARANDO: " + msg)
	}
	emit("log", evt{"msg": "PARANDO: " + msg, "lvl": "warn"})
	_ = o
}
