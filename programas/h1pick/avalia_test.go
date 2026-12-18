package main

import "testing"

func b(v bool) *bool       { return &v }
func f(v float64) *float64 { return &v }
func i(v int) *int         { return &v }

func bom() candidato {
	return candidato{
		Handle: "bom", BountyMin: f(25), Relatorios90d: i(10), IdadeDias: i(20),
		CadastroGratis: b(true), ServicoGratis: b(true), ExigeConvite: b(false),
		SuperficieWeb: b(true), Friccao: "nenhuma", Wildcard: b(true),
		SafeHarbor: b(true), RespostaDias: f(2), UltimoResolvido: i(9),
	}
}

func TestAprovadoSemPendencia(t *testing.T) {
	a := avalia(bom())
	if a.Status != stAprovado {
		t.Fatalf("status=%s motivos=%v pendencias=%v", a.Status, a.Motivos, a.Pendencias)
	}
	if a.Score <= 0 || a.Score > 100 {
		t.Fatalf("nota fora da faixa: %v", a.Score)
	}
}

func TestFiltrosDurosReprovam(t *testing.T) {
	casos := map[string]func(*candidato){
		"não paga":         func(c *candidato) { c.BountyMin = f(0) },
		"paga menos de 1":  func(c *candidato) { c.BountyMin = f(0.5) },
		"cadastro pago":    func(c *candidato) { c.CadastroGratis = b(false) },
		"serviço pago":     func(c *candidato) { c.ServicoGratis = b(false) },
		"exige convite":    func(c *candidato) { c.ExigeConvite = b(true) },
		"sem superfície":   func(c *candidato) { c.SuperficieWeb = b(false) },
		"exige cartão":     func(c *candidato) { c.Friccao = "cartao" },
		"telefone de fora": func(c *candidato) { c.Friccao = "telefone-estrangeiro" },
		"exige documento":  func(c *candidato) { c.Friccao = "documento" },
	}
	for nome, mut := range casos {
		c := bom()
		mut(&c)
		if a := avalia(c); a.Status != stReprovado {
			t.Errorf("%s: esperava reprovado, veio %s (%v)", nome, a.Status, a.Detalhe)
		}
	}
}

func TestCampoAusenteViraPendencia(t *testing.T) {
	c := bom()
	c.Relatorios90d = nil
	c.BountyMin = nil
	a := avalia(c)
	if a.Status != stPendente {
		t.Fatalf("esperava pendente, veio %s", a.Status)
	}
	if len(a.Pendencias) < 2 {
		t.Fatalf("esperava >=2 pendências, veio %v", a.Pendencias)
	}
}

func TestBountyBaixoPontuaMais(t *testing.T) {
	if notaBounty(1) <= notaBounty(100) {
		t.Fatalf("US$1 (%v) deveria valer mais que US$100 (%v)", notaBounty(1), notaBounty(100))
	}
	if notaBounty(600) != 0 {
		t.Fatalf("bounty muito alto deveria zerar, veio %v", notaBounty(600))
	}
	if notaBounty(0.5) != 0 {
		t.Fatalf("abaixo do piso não pontua, veio %v", notaBounty(0.5))
	}
}

func TestPoucaConcorrenciaPontuaMais(t *testing.T) {
	if notaRelatorios(5) <= notaRelatorios(500) {
		t.Fatal("programa com 5 relatórios deveria valer mais que um com 500")
	}
	if notaIdade(15) <= notaIdade(300) {
		t.Fatal("programa novo deveria valer mais que programa antigo")
	}
	if notaIdade(400) != 0 || notaRelatorios(100000) != 0 {
		t.Fatal("extremos deveriam zerar, não ficar negativos")
	}
}

func TestRespostaRapidaPontuaMais(t *testing.T) {
	if notaResposta(1) <= notaResposta(10) {
		t.Fatalf("resposta em 1 dia (%v) deveria valer mais que em 10 (%v)", notaResposta(1), notaResposta(10))
	}
	if notaResposta(45) != 0 {
		t.Fatalf("time que só responde depois de 45 dias não pontua, veio %v", notaResposta(45))
	}
	rapido, lento := bom(), bom()
	rapido.Handle, rapido.RespostaDias = "rapido", f(1)
	lento.Handle, lento.RespostaDias = "lento", f(20)
	if avalia(rapido).Score <= avalia(lento).Score {
		t.Fatal("programa que responde rápido deveria ranquear acima do lento")
	}
	if len(avalia(lento).Alertas) == 0 {
		t.Fatal("esperava alerta sobre fila lenta")
	}
}

func TestProgramaParadoAlertaEPontuaMenos(t *testing.T) {
	morto := bom()
	morto.UltimoResolvido = i(200)
	a := avalia(morto)
	if a.Score >= avalia(bom()).Score {
		t.Fatal("programa sem resolver nada há 200 dias deveria pontuar menos")
	}
	if len(a.Alertas) == 0 {
		t.Fatal("esperava alerta de programa possivelmente morto")
	}
}

func TestJaTrabalhadoReprova(t *testing.T) {
	c := bom()
	c.JaTrabalhado = b(true)
	a := avalia(c)
	if a.Status != stReprovado {
		t.Fatalf("programa já trabalhado deveria reprovar, veio %s", a.Status)
	}
}

func TestOrdemAprovadoAntesDePendenteEReprovado(t *testing.T) {
	rep := bom()
	rep.Handle, rep.BountyMin = "rep", f(0)
	pen := bom()
	pen.Handle, pen.Relatorios90d = "pen", nil
	res := []avaliacao{avalia(rep), avalia(pen), avalia(bom())}
	ordena(res)
	if res[0].Handle != "bom" || res[1].Handle != "pen" || res[2].Handle != "rep" {
		t.Fatalf("ordem errada: %s %s %s", res[0].Handle, res[1].Handle, res[2].Handle)
	}
}

func TestEscopoSemWildcardAlerta(t *testing.T) {
	c := bom()
	c.Wildcard, c.AssetsInScope = b(false), i(44)
	a := avalia(c)
	if a.Status != stAprovado {
		t.Fatalf("sem wildcard não pode reprovar, veio %s", a.Status)
	}
	if len(a.Alertas) == 0 {
		t.Fatal("esperava alerta sobre escopo sem wildcard")
	}
}
