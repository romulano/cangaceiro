package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func secaoDoSegredoNoPrompt(t *testing.T, s string) string {
	t.Helper()
	i := strings.Index(s, "SEGREDO ENCONTRADO")
	if i < 0 {
		t.Fatal("a seção do segredo não está no prompt de sistema")
	}
	resto := s[i:]
	if j := strings.Index(resto, "REGRAS DA SUA RESPOSTA"); j >= 0 {
		resto = resto[:j]
	}
	if j := strings.Index(resto, "O QUE VOCÊ REPROVA DE SAÍDA"); j >= 0 {
		resto = resto[:j]
	}
	return resto
}

func TestPersonalidadeMandaMedirOQueOSegredoAbre(t *testing.T) {
	a := analistaDeTeste(t)
	sec := strings.ToLower(secaoDoSegredoNoPrompt(t, a.personalidade()))

	exigencias := map[string]string{
		"de onde o segredo é":            "onde",
		"o que ele abre":                 "o_que_abre",
		"se foi validado":                "validado",
		"o vocabulário do não medido":    "nao-validado",
		"o vocabulário do não medível":   "nao-verificavel",
		"a chave pública por projeto":    "anon",
		"o outro lado, que é crítico":    "row level security",
		"o teto sem medição":             `"low"`,
		"o estado que não vira afirmado": "duvidoso",
		"onde vai o comando que mede":    "controle_negativo",
	}
	for nome, trecho := range exigencias {
		if !strings.Contains(sec, trecho) {
			t.Errorf("a seção do segredo não diz %s (%q)", nome, trecho)
		}
	}

	for nome, trecho := range map[string]string{
		"o lado público por desenho":        "pública por desenho",
		"o lado secreto por desenho":        "secreta por desenho",
		"a credencial que é secreta e vaza": "service_role",
		"que medição já nos dados conta":    "medição já presente nos dados",
	} {
		if !strings.Contains(sec, trecho) {
			t.Errorf("a seção não diz %s (%q)", nome, trecho)
		}
	}
}

func TestReceituarioSoApareceEmValidarEPropor(t *testing.T) {
	a := analistaDeTeste(t)
	const marca = "COMO SE MEDE UM SEGREDO"

	if strings.Contains(a.personalidade(), marca) {
		t.Error("o receituário voltou para o prompt de sistema: `escolher` paga por ele sem usar")
	}
	if strings.Contains(a.promptEscolher("(estado)", "(feito)"), marca) {
		t.Error("`escolher` não julga segredo e não deve carregar o receituário")
	}
	for nome, p := range map[string]string{
		"validar": a.promptValidar(`{"ftype":"segredo-no-front"}`, "(nada)"),
		"propor":  a.promptPropor(`{"ftype":"segredo-no-front"}`, "(nada)"),
	} {
		if !strings.Contains(p, marca) {
			t.Errorf("a tarefa %q perdeu o receituário: ela é uma das duas que o usa", nome)
		}
	}

	rec := a.secaoComoMedirSegredo()
	for _, ferramenta := range []string{
		"supaprobe", "suparealtime", "ghdork", "jwtprobe", "authzprobe",
		"formbrute", "httpbrute", "awsreq", "s3cli", "awscall", "awssigcrack",
	} {
		if !strings.Contains(rec, ferramenta) {
			t.Errorf("o receituário não diz como medir com %q", ferramenta)
		}
	}
}

func TestPromptDeSistemaCabeNoOrcamento(t *testing.T) {
	a := analistaDeTeste(t)
	const teto = 5000
	if n := len(a.personalidade()); n > teto {
		t.Errorf("o prompt de sistema tem %d bytes (teto %d): o que cresceu pertence ao sistema, "+
			"ou é receituário de uma tarefa só?", n, teto)
	}
	sec := len(a.secaoDoSegredo())
	if sec*2 > len(a.personalidade()) {
		t.Errorf("a seção do segredo tem %d dos %d bytes do sistema — voltou a dominar o prompt",
			sec, len(a.personalidade()))
	}
}

func TestPromptNaoNomeiaFerramentaProibida(t *testing.T) {
	a := analistaDeTeste(t)
	textos := map[string]string{
		"a seção do segredo":  secaoDoSegredoNoPrompt(t, a.personalidade()),
		"o receituário":       a.secaoComoMedirSegredo(),
		"o prompt de validar": a.promptValidar(`{"ftype":"segredo-no-front"}`, "(nada)"),
		"o prompt de propor":  a.promptPropor(`{"ftype":"segredo-no-front"}`, "(nada)"),
	}
	if len(ferramentasProibidas) == 0 {
		t.Fatal("a lista de proibidas está vazia: o teste não prova nada")
	}
	for onde, texto := range textos {
		baixo := strings.ToLower(texto)
		for ferramenta := range ferramentasProibidas {
			if strings.Contains(baixo, strings.ToLower(ferramenta)) {
				t.Errorf("%s propõe %q, que os trilhos recusam de saída", onde, ferramenta)
			}
		}
	}
	if !strings.Contains(a.secaoComoMedirSegredo(), "porta 22") {
		t.Error("o receituário não diz que credencial de SSH não se mede por aqui")
	}
}

func TestSecaoDoSegredoNaoMandaDescartar(t *testing.T) {
	a := analistaDeTeste(t)
	sec := strings.ToLower(secaoDoSegredoNoPrompt(t, a.personalidade()))
	for _, proibido := range []string{"descarte", "ignore", "desconsidere"} {
		if strings.Contains(sec, proibido) {
			t.Errorf("a seção manda %q — a instrução é medir, não jogar fora", proibido)
		}
	}
	if !strings.Contains(sec, "item 7") {
		t.Error("a seção não reafirma o item 7 — segredo em bundle continua sendo lugar de valor")
	}
}

func TestSecaoDoSegredoVemAntesDoQueSeReprova(t *testing.T) {
	a := analistaDeTeste(t)
	s := a.personalidade()
	item7 := strings.Index(s, "7. exposição: segredo em bundle")
	secao := strings.Index(s, "SEGREDO ENCONTRADO")
	reprova := strings.Index(s, "O QUE VOCÊ REPROVA DE SAÍDA")
	if item7 < 0 || secao < 0 || reprova < 0 {
		t.Fatalf("faltou uma das três seções: item7=%d secao=%d reprova=%d", item7, secao, reprova)
	}
	if !(item7 < secao && secao < reprova) {
		t.Errorf("ordem errada: item7=%d, seção=%d, reprova=%d", item7, secao, reprova)
	}
}

func TestPromptValidarPedeOsTresCamposDoSegredo(t *testing.T) {
	a := analistaDeTeste(t)
	p := a.promptValidar(`{"ftype":"segredo-no-front"}`, "(nada)")
	for _, marca := range []string{
		`"segredo"`, `"onde"`, `"o_que_abre"`, `"validado"`,
		"nao-validado", "nao-verificavel",
	} {
		if !strings.Contains(p, marca) {
			t.Errorf("o esquema do validar não pede %s", marca)
		}
	}
	if !strings.Contains(p, "seis perguntas") {
		t.Error("o prompt ainda anuncia as cinco perguntas antigas")
	}
}

func TestVereditoDeSegredoFazRoundTripComOrigemEValidacao(t *testing.T) {
	bruto := `{"status":"confirmado","sev_sugerida":"crit","segredo":{` +
		`"onde":"/assets/app.4f2c.js linha 1, SUPABASE_ANON_KEY",` +
		`"o_que_abre":"REST do Supabase sem RLS: GET /rest/v1/usuarios devolveu 812 linhas",` +
		`"validado":"validado"}}`
	var v Veredito
	if err := decodificar("```json\n"+bruto+"\n```", &v); err != nil {
		t.Fatal(err)
	}
	if v.Segredo == nil {
		t.Fatal("o objeto segredo sumiu no parsing")
	}
	if v.Segredo.Onde == "" || v.Segredo.OQueAbre == "" || v.Segredo.Validado == "" {
		t.Errorf("campo vazio depois do parsing: %+v", v.Segredo)
	}
}

func TestSegredoSerializaNoContratoDoVeredito(t *testing.T) {
	b, err := json.Marshal(Veredito{
		Status: "confirmado",
		Segredo: &Segredo{
			Onde: "/assets/app.js:1", OQueAbre: "REST sem RLS", Validado: "validado",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, campo := range []string{`"segredo"`, `"onde"`, `"o_que_abre"`, `"validado"`} {
		if !strings.Contains(string(b), campo) {
			t.Errorf("falta %s no veredito: %s", campo, b)
		}
	}
	b2, _ := json.Marshal(Veredito{Status: "confirmado"})
	if strings.Contains(string(b2), "segredo") {
		t.Errorf("veredito sem segredo saiu com o campo: %s", b2)
	}
}

func TestSegredoNaoValidadoNaoSaiComoCritico(t *testing.T) {
	a := analistaComResposta(t, `{"status":"confirmado","confianca":0.9,
	  "porque":"chave de API exposta no bundle",
	  "sev_sugerida":"crit",
	  "segredo":{"onde":"/assets/app.4f2c.js linha 1","o_que_abre":"Supabase","validado":""}}`)

	v, err := a.Validar(context.Background(), `{"ftype":"segredo-no-front"}`, "(nada)")
	if err != nil {
		t.Fatal(err)
	}
	if v.SevSugerida == "crit" || v.SevSugerida == "high" || v.SevSugerida == "med" {
		t.Errorf("segredo não medido saiu como %q", v.SevSugerida)
	}
	if v.SevSugerida != tetoSevSemMedicao {
		t.Errorf("teto = %q, esperava %q", v.SevSugerida, tetoSevSemMedicao)
	}
	if v.Status == "confirmado" {
		t.Error("segredo não medido saiu como confirmado")
	}
	if !strings.Contains(v.Porque, "não validado") {
		t.Errorf("o rebaixamento não aparece em porque: %q", v.Porque)
	}
	if v.Segredo == nil || v.Segredo.Validado != "nao-validado" {
		t.Errorf("validado não foi normalizado: %+v", v.Segredo)
	}
}

func TestSegredoNaoVerificavelParaEmProvavel(t *testing.T) {
	a := analistaComResposta(t, `{"status":"confirmado","sev_sugerida":"high",
	  "porque":"AKIA no bundle, sem a secret",
	  "segredo":{"onde":"/js/main.js linha 88","o_que_abre":"AWS, conta desconhecida",
	  "validado":"nao-verificavel"}}`)

	v, err := a.Validar(context.Background(), `{"ftype":"segredo-no-front"}`, "(nada)")
	if err != nil {
		t.Fatal(err)
	}
	if v.Status != "provavel" {
		t.Errorf("status = %q, esperava provavel", v.Status)
	}
	if v.SevSugerida != tetoSevSemMedicao {
		t.Errorf("sev = %q, esperava %q", v.SevSugerida, tetoSevSemMedicao)
	}
	if !strings.Contains(v.Porque, "não verificável") {
		t.Errorf("o motivo do teto não aparece em porque: %q", v.Porque)
	}
}

func TestSegredoMedidoMantemACriticidade(t *testing.T) {
	a := analistaComResposta(t, `{"status":"confirmado","sev_sugerida":"crit",
	  "porque":"RLS desligada: a chave anon lê a tabela usuarios inteira",
	  "segredo":{"onde":"/assets/app.4f2c.js linha 1",
	  "o_que_abre":"REST do Supabase: GET /rest/v1/usuarios devolveu 812 linhas com e-mail e hash",
	  "validado":"validado"}}`)

	v, err := a.Validar(context.Background(), `{"ftype":"supabase-exposto"}`, "(nada)")
	if err != nil {
		t.Fatal(err)
	}
	if v.SevSugerida != "crit" || v.Status != "confirmado" {
		t.Errorf("segredo medido foi rebaixado: status=%q sev=%q", v.Status, v.SevSugerida)
	}
	if strings.HasPrefix(v.Porque, "[") {
		t.Errorf("porque ganhou prefixo de rebaixamento: %q", v.Porque)
	}
}

func TestAchadoDeSegredoSemObjetoTambemCaiNoTeto(t *testing.T) {
	a := analistaComResposta(t, `{"status":"confirmado","sev_sugerida":"crit",
	  "porque":"token no bundle"}`)
	v, err := a.Validar(context.Background(), `{"kind":"finding","ftype":"segredo-no-front"}`, "(nada)")
	if err != nil {
		t.Fatal(err)
	}
	if v.SevSugerida != tetoSevSemMedicao || v.Status == "confirmado" {
		t.Errorf("achado de segredo sem medição não foi rebaixado: status=%q sev=%q", v.Status, v.SevSugerida)
	}
}

func TestAchadoQueAFerramentaJaMediuNaoERebaixado(t *testing.T) {
	casos := map[string]string{
		"service_role decodificado do próprio JWT, offline (webloot/supaprobe, crit)": `{"kind":"finding","ftype":"supabase-service-role","sev":"crit","detail":"esta chave BYPASSA a Row Level Security"}`,
		"HMAC do JWT já quebrado por wordlist (jwtprobe, crit)":                       `{"kind":"finding","ftype":"jwt-segredo-fraco","sev":"crit","detail":"segredo: secret123"}`,
		"o alvo ACEITOU o par, com controle negativo (formbrute, crit)":               `{"kind":"finding","ftype":"login-fraco","sev":"crit","alvo":"admin"}`,
		"chave privada PEM lida por travessia (lfiprobe, crit)":                       `{"kind":"finding","ftype":"lfi-chave-privada","sev":"crit","detail":"-----BEGIN PRIVATE KEY-----"}`,
		"credencial aceita pelo alvo (contrato do cred)":                              `{"kind":"cred","user":"admin","secret":"s3nh4","valid":true}`,
		"ghdork já verificou a chave contra a identidade":                             `{"kind":"finding","ftype":"segredo-vazado","sev":"crit","veredito":"VIVA"}`,
	}
	for nome, achado := range casos {
		a := analistaComResposta(t, `{"status":"confirmado","confianca":0.9,
		  "porque":"a ferramenta emissora já provou o que a chave abre",
		  "sev_sugerida":"crit"}`)
		v, err := a.Validar(context.Background(), achado, "(nada)")
		if err != nil {
			t.Fatalf("%s: %v", nome, err)
		}
		if v.SevSugerida != "crit" || v.Status != "confirmado" {
			t.Errorf("%s: rebaixado para status=%q sev=%q — %s", nome, v.Status, v.SevSugerida, v.Porque)
		}
	}
}

func TestChavePublicaSemMedicaoContinuaNoTeto(t *testing.T) {
	casos := map[string]string{
		"anon key do Supabase no bundle, ninguém mediu": `{"kind":"finding","ftype":"segredo-no-front","sev":"high","detail":"SUPABASE_ANON_KEY = eyJhbGciOiJIUzI1NiJ9.eyJyZWYiOiJ4eXoifQ.aa"}`,
		"instância Supabase mais a chave anon (med)":    `{"kind":"finding","ftype":"supabase-exposto","sev":"med","detail":"o front-end fala direto com o banco"}`,
		"apiKey do Firebase, que é pública por desenho": `{"kind":"finding","ftype":"segredo-no-front","sev":"high","detail":"apiKey: AIzaSyA0000000000000000000000000000000"}`,
		"pk_ da Stripe e chave de teste não abrem nada": `{"kind":"finding","ftype":"segredo-no-front","sev":"high","detail":"pk_live_abc e ` + "sk_" + "test_4eC39HqLyjWDarjtT1zdp7dc" + `"}`,
		"Content-Range citado na prosa não é medição":   `{"kind":"finding","ftype":"supabase-exposto","sev":"med","detail":"GET /rest/v1/usuarios 206 Content-Range: 0-811/812"}`,
	}
	for nome, achado := range casos {
		a := analistaComResposta(t, `{"status":"confirmado","sev_sugerida":"crit",
		  "porque":"chave de API exposta no bundle"}`)
		v, err := a.Validar(context.Background(), achado, "(nada)")
		if err != nil {
			t.Fatalf("%s: %v", nome, err)
		}
		if v.SevSugerida != tetoSevSemMedicao || v.Status == "confirmado" {
			t.Errorf("%s: escapou do teto com status=%q sev=%q", nome, v.Status, v.SevSugerida)
		}
	}
}

func TestValidadoComCamposVaziosNaoEscapaDoTeto(t *testing.T) {
	casos := map[string]*Segredo{
		"os dois campos em branco":     {Onde: "", OQueAbre: "", Validado: "validado"},
		"só espaço em branco":          {Onde: "   ", OQueAbre: "\t\n", Validado: "validado"},
		"placeholder no lugar do onde": {Onde: "n/a", OQueAbre: "REST do Supabase, tabela usuarios", Validado: "validado"},
		"\"no bundle\" não é um onde":  {Onde: "no bundle", OQueAbre: "a base do projeto", Validado: "validado"},
		"o que abre não preenchido":    {Onde: "/assets/app.4f2c.js linha 1", OQueAbre: "-", Validado: "validado"},
	}
	for nome, seg := range casos {
		b, err := json.Marshal(Veredito{
			Status: "confirmado", SevSugerida: "crit",
			Porque: "chave no bundle", Segredo: seg,
		})
		if err != nil {
			t.Fatal(err)
		}
		a := analistaComResposta(t, string(b))
		v, err := a.Validar(context.Background(), `{"kind":"finding","ftype":"segredo-no-front"}`, "(nada)")
		if err != nil {
			t.Fatalf("%s: %v", nome, err)
		}
		if v.SevSugerida != tetoSevSemMedicao || v.Status == "confirmado" {
			t.Errorf("%s: objeto pela metade atravessou o teto (status=%q sev=%q)", nome, v.Status, v.SevSugerida)
		}
		if v.Segredo == nil || v.Segredo.Validado != "nao-validado" {
			t.Errorf("%s: o campo continuou dizendo validado: %+v", nome, v.Segredo)
		}
		if !strings.Contains(v.Porque, "sem \"onde\"") {
			t.Errorf("%s: o motivo do rebaixamento não aparece em porque: %q", nome, v.Porque)
		}
	}
}

func TestCampoMedidoAceitaMedicaoDeVerdadeERecusaPlaceholder(t *testing.T) {
	bons := []string{
		"/assets/app.4f2c.js linha 1, SUPABASE_ANON_KEY=eyJhbGci...",
		"REST do projeto xyz: GET /rest/v1/usuarios devolveu 812 linhas",
		"s3://backup-prod (listagem completa)",
	}
	for _, b := range bons {
		if !campoMedido(b) {
			t.Errorf("campoMedido(%q) recusou uma medição legítima", b)
		}
	}
	for _, r := range []string{"", "  ", "-", "n/a", "N/A", "no bundle", "?", "TBD", "x"} {
		if campoMedido(r) {
			t.Errorf("campoMedido(%q) aceitou um campo que não preenche nada", r)
		}
	}
}

func TestPortasDeEscapeDoTetoSaoEstreitas(t *testing.T) {
	secretas := map[string]bool{
		`{"kind":"finding","ftype":"supabase-service-role"}`:                              true,
		`{"kind":"finding","ftype":"supabase-service-role-no-front"}`:                     true,
		`{"kind":"finding","ftype":"login-fraco"}`:                                        true,
		`{"kind":"finding","ftype":"git-segredo-historico"}`:                              true,
		`{"kind":"cred","user":"admin","secret":"x"}`:                                     true,
		`{"ftype":"segredo-no-front","valor":"AKIA1234567890ABCDEF"}`:                     true,
		`{"ftype":"segredo-no-front","valor":"-----BEGIN OPENSSH PRIVATE KEY-----"}`:      true,
		`{"kind":"cred","secret":"ghp_0123456789abcdefghijABCDEFGHIJKLMN"}`:               true,
		`{"detail":"AKIA1234567890ABCDEF"}`:                                               false,
		`{"detail":"-----BEGIN OPENSSH PRIVATE KEY-----"}`:                                false,
		`{"detail":"// TODO: mover para service_role no servidor"}`:                       false,
		`{"url":"https://alvo/docs/sk_live_exemplo"}`:                                     false,
		`{"title":"ghp_0123456789abcdefghijABCDEFGHIJKLMN"}`:                              false,
		`{"ftype":"segredo-no-front","valor":"AKIAIOSFODNN7EXAMPLE"}`:                     false,
		`{"ftype":"segredo-no-front","valor":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}`: false,
		`{"ftype":"segredo-no-front","valor":"sk_` + `live_4eC39HqLyjWDarjtT1zdp7dc"}`:    false,
		`{"kind":"finding","ftype":"segredo-no-front"}`:                                   false,
		`{"kind":"finding","ftype":"supabase-exposto"}`:                                   false,
		`{"valor":"AIzaSyA0000000000000000000000000000000"}`:                              false,
		`{"detail":"a implantação fica na Ásia, região ap-southeast"}`:                    false,
		`{"valor":"` + "sk_" + "test_4eC39HqLyjWDarjtT1zdp7dc" + `"}`:                     false,
	}
	for achado, quero := range secretas {
		if got := ehCredencialSecretaPorDesenho(achado); got != quero {
			t.Errorf("ehCredencialSecretaPorDesenho(%q) = %v, queria %v", achado, got, quero)
		}
	}

	medidos := map[string]bool{
		`{"kind":"cred","valid": true}`:                       true,
		`{"veredito":"VIVA"}`:                                 true,
		`{"veredito":"viva"}`:                                 true,
		`{"detail":"206 Content-Range: 0-811/812"}`:           false,
		`{"detail":"xhr.getResponseHeader('Content-Range')"}`: false,
		`{"detail":"arn:aws:iam::551234567890:user/dep"}`:     false,
		`{"veredito":"MORTA"}`:                                false,
		`{"detail":"401 com 42501: a RLS respondeu"}`:         false,
		`{"detail":"chave anon no bundle"}`:                   false,
		`{"kind":"cred","valid": false}`:                      false,
	}
	for achado, quero := range medidos {
		if got := medicaoJaNosDados(achado); got != quero {
			t.Errorf("medicaoJaNosDados(%q) = %v, queria %v", achado, got, quero)
		}
	}
}

func TestProsaDoAlvoNaoDesarmaOTeto(t *testing.T) {
	casos := map[string]string{
		"comentário de JS citando service_role":   `{"kind":"finding","ftype":"segredo-no-front","sev":"high","detail":"// TODO: mover para service_role no servidor"}`,
		"chamada de função citando Content-Range": `{"kind":"finding","ftype":"segredo-no-front","sev":"high","detail":"xhr.getResponseHeader('Content-Range')"}`,
		"caminho de URL citando sk_live_":         `{"kind":"finding","ftype":"segredo-no-front","sev":"high","url":"https://alvo/docs/sk_live_exemplo"}`,
		"título com o formato da chave da AWS":    `{"kind":"finding","ftype":"segredo-no-front","sev":"high","title":"AKIA1234567890ABCDEF citada no bundle"}`,
		"corpo de resposta com um PAT do GitHub":  `{"kind":"finding","ftype":"segredo-no-front","sev":"high","body":"ghp_0123456789abcdefghijABCDEFGHIJKLMN"}`,
		"amostra com cabeçalho PEM":               `{"kind":"finding","ftype":"supabase-exposto","sev":"med","sample":"-----BEGIN PRIVATE KEY-----"}`,
		"mensagem citando arn de identidade":      `{"kind":"finding","ftype":"segredo-no-front","sev":"high","msg":"arn:aws:iam::551234567890:user/deploy"}`,
	}
	for nome, achado := range casos {
		if ehCredencialSecretaPorDesenho(achado) {
			t.Errorf("%s: prosa do alvo abriu a porta de credencial secreta", nome)
		}
		if medicaoJaNosDados(achado) {
			t.Errorf("%s: prosa do alvo passou por medição", nome)
		}
		a := analistaComResposta(t, `{"status":"confirmado","confianca":0.9,
		  "sev_sugerida":"crit","porque":"chave de API exposta no bundle"}`)
		v, err := a.Validar(context.Background(), achado, "(nada)")
		if err != nil {
			t.Fatalf("%s: %v", nome, err)
		}
		if v.SevSugerida != tetoSevSemMedicao || v.Status == "confirmado" {
			t.Errorf("%s: o teto foi desarmado por texto do alvo (status=%q sev=%q)",
				nome, v.Status, v.SevSugerida)
		}
	}
}

func TestAchadoRealDoEmissorAtravessaPeloCampoEstrutural(t *testing.T) {
	casos := map[string]struct {
		achado string
		sev    string
		status string
	}{
		"web-loot: service_role decodificado do próprio JWT": {
			achado: `{"kind":"finding","ftype":"supabase-service-role","sev":"crit",` +
				`"title":"chave service_role da Supabase publicada no front-end",` +
				`"detail":"esta chave BYPASSA a Row Level Security e dá acesso administrativo ao banco. A chave é esta, inteira: eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.aa",` +
				`"url":"http://alvo.lab/app.js","alvo":"eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.aa"}`,
			sev: "crit", status: "confirmado",
		},
		"web-loot: cred com o alvo tendo aceitado o par": {
			achado: `{"kind":"cred","user":"rhbackup","secret":"Bkp@Server#2024","type":"password",` +
				`"target":"172.20.7.215","service":"ssh","valid":true}`,
			sev: "crit", status: "confirmado",
		},
		"ghdork: a chave respondeu por uma identidade real": {
			achado: `{"kind":"finding","ftype":"segredo-vazado","sev":"crit","title":"AWS em org/infra",` +
				`"url":"https://github.com/org/infra/blob/main/.env","alvo":"org/infra/.env",` +
				`"padrao":"aws-akid","provedor":"AWS","valor":"AKIA1234567890ABCDEF","veredito":"VIVA"}`,
			sev: "crit", status: "confirmado",
		},
		"web-loot: sk_live_ no bundle, em campo de valor": {
			achado: `{"kind":"finding","ftype":"segredo-no-front","sev":"high",` +
				`"title":"chave/token em texto puro em app.js",` +
				`"detail":"chave/token em texto puro: ` + "`STRIPE_SECRET`" + ` = sk_` + `live_9zQxK2mN8pR4tV6wY0aB3cD5 (em http://alvo.lab/app.js)",` +
				`"url":"http://alvo.lab/app.js","alvo":"STRIPE_SECRET","valor":"sk_` + `live_9zQxK2mN8pR4tV6wY0aB3cD5"}`,
			sev: tetoSevCredencialVazada, status: "confirmado",
		},
		"supaprobe: supabase-exposto, a chave ANON, ninguém mediu": {
			achado: `{"kind":"finding","ftype":"supabase-exposto","sev":"med",` +
				`"title":"o front-end publica a instância Supabase e sua chave",` +
				`"detail":"URL(s): https://xyz.supabase.co; chave(s): 2. Isso é o desenho da plataforma — a chave anon é pública —, mas significa que a superfície de teste é o banco inteiro, mediada só pela RLS.",` +
				`"url":"https://xyz.supabase.co"}`,
			sev: tetoSevSemMedicao, status: "duvidoso",
		},
		"web-loot: supabase-exposto com o comando de medição no detalhe": {
			achado: `{"kind":"finding","ftype":"supabase-exposto","sev":"med",` +
				`"title":"aplicação Supabase: instância https://xyz.supabase.co",` +
				`"detail":"o front-end fala DIRETO com o banco: a chave publicada aqui é a autorização. Meça com: supaprobe -u https://xyz.supabase.co -k eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.bb -all -dump",` +
				`"url":"https://xyz.supabase.co","alvo":"eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.bb"}`,
			sev: tetoSevSemMedicao, status: "duvidoso",
		},
	}
	for nome, c := range casos {
		a := analistaComResposta(t, `{"status":"confirmado","confianca":0.9,
		  "sev_sugerida":"crit","porque":"chave encontrada no bundle"}`)
		v, err := a.Validar(context.Background(), c.achado, "(nada)")
		if err != nil {
			t.Fatalf("%s: %v", nome, err)
		}
		if v.SevSugerida != c.sev || v.Status != c.status {
			t.Errorf("%s: status=%q sev=%q, esperava status=%q sev=%q — %s",
				nome, v.Status, v.SevSugerida, c.status, c.sev, v.Porque)
		}
	}
}

func TestCredencialSecretaSemMedicaoParaEmHigh(t *testing.T) {
	casos := map[string]string{
		"AKIA em campo de valor, sem sts:GetCallerIdentity": `{"kind":"finding","ftype":"segredo-no-front","sev":"high","valor":"AKIA1234567890ABCDEF"}`,
		"sk_live_ da Stripe em campo de valor":              `{"kind":"finding","ftype":"segredo-no-front","sev":"high","valor":"sk_` + `live_9zQxK2mN8pR4tV6wY0aB3cD5"}`,
		"PAT do GitHub em campo de valor":                   `{"kind":"finding","ftype":"segredo-no-front","sev":"high","valor":"ghp_0123456789abcdefghijABCDEFGHIJKLMN"}`,
		"cred sem valid: vazou, mas ninguém a testou":       `{"kind":"cred","user":"root","secret":"S3nh4!","type":"password"}`,
	}
	for nome, achado := range casos {
		a := analistaComResposta(t, `{"status":"confirmado","confianca":0.9,
		  "sev_sugerida":"crit","porque":"credencial secreta no bundle"}`)
		v, err := a.Validar(context.Background(), achado, "(nada)")
		if err != nil {
			t.Fatalf("%s: %v", nome, err)
		}
		if v.SevSugerida != tetoSevCredencialVazada {
			t.Errorf("%s: sev = %q, esperava %q", nome, v.SevSugerida, tetoSevCredencialVazada)
		}
		if !strings.Contains(v.Porque, "sem medição de impacto") {
			t.Errorf("%s: o teto não aparece em porque: %q", nome, v.Porque)
		}
		if v.Status != "confirmado" {
			t.Errorf("%s: o teto da credencial vazada mexeu no status (%q)", nome, v.Status)
		}
	}

	a := analistaComResposta(t, `{"status":"provavel","sev_sugerida":"med",
	  "porque":"chave de escopo pequeno"}`)
	v, err := a.Validar(context.Background(),
		`{"kind":"finding","ftype":"segredo-no-front","valor":"AKIA1234567890ABCDEF"}`, "(nada)")
	if err != nil {
		t.Fatal(err)
	}
	if v.SevSugerida != "med" {
		t.Errorf("o teto promoveu a severidade: %q", v.SevSugerida)
	}
}

func TestCredencialSecretaMedidaVoltaAAlcancarCrit(t *testing.T) {
	casos := map[string]struct{ achado, resposta string }{
		"o ghdork verificou a chave contra a identidade": {
			achado: `{"kind":"finding","ftype":"segredo-no-front","sev":"high",` +
				`"valor":"AKIA1234567890ABCDEF","veredito":"viva"}`,
			resposta: `{"status":"confirmado","sev_sugerida":"crit","porque":"chave viva"}`,
		},
		"o modelo mediu e preencheu os três campos": {
			achado: `{"kind":"finding","ftype":"segredo-no-front","sev":"high","valor":"AKIA1234567890ABCDEF"}`,
			resposta: `{"status":"confirmado","sev_sugerida":"crit","porque":"a chave abre o bucket de backups",
			  "segredo":{"onde":"/js/app.4f2c.js linha 88","o_que_abre":"s3://backup-prod: ListBucket devolveu 2.104 objetos","validado":"validado"}}`,
		},
	}
	for nome, c := range casos {
		a := analistaComResposta(t, c.resposta)
		v, err := a.Validar(context.Background(), c.achado, "(nada)")
		if err != nil {
			t.Fatalf("%s: %v", nome, err)
		}
		if v.SevSugerida != "crit" || v.Status != "confirmado" {
			t.Errorf("%s: medição não devolveu crit (status=%q sev=%q) — %s",
				nome, v.Status, v.SevSugerida, v.Porque)
		}
	}
}

func TestExemploDaDocumentacaoNaoAbreAPorta(t *testing.T) {
	casos := map[string]string{
		"o AKIA canônico da AWS":                `{"kind":"finding","ftype":"segredo-no-front","sev":"high","valor":"AKIAIOSFODNN7EXAMPLE"}`,
		"a secret que a AWS publica ao lado":    `{"kind":"finding","ftype":"segredo-no-front","sev":"high","valor":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}`,
		"qualquer AKIA com EXAMPLE no corpo":    `{"kind":"finding","ftype":"segredo-no-front","sev":"high","valor":"AKIAEXAMPLEKEY123456"}`,
		"a sk_live_ que a própria Stripe posta": `{"kind":"finding","ftype":"segredo-no-front","sev":"high","valor":"sk_` + `live_4eC39HqLyjWDarjtT1zdp7dc"}`,
	}
	for nome, achado := range casos {
		if ehCredencialSecretaPorDesenho(achado) {
			t.Errorf("%s: exemplo de documentação virou credencial secreta", nome)
		}
		a := analistaComResposta(t, `{"status":"confirmado","sev_sugerida":"crit",
		  "porque":"chave da AWS no bundle"}`)
		v, err := a.Validar(context.Background(), achado, "(nada)")
		if err != nil {
			t.Fatalf("%s: %v", nome, err)
		}
		if v.SevSugerida != tetoSevSemMedicao {
			t.Errorf("%s: sev = %q, esperava o teto %q", nome, v.SevSugerida, tetoSevSemMedicao)
		}
	}
}

func TestCampoMedidoRecusaOsVizinhosDoPlaceholder(t *testing.T) {
	for _, r := range []string{
		"???", "????", "----", "-----", "....", "??!", "N/A ?", "n/a.", "n.a.",
		"n/d", "nd/na", "unknown", "sem info", "tbd.", "todo:", "xxxx", "none.",
		"null.", "desconhecido.", "idem.", "ver acima", "a ver", "no bundle js",
		"nao sei ainda",
	} {
		if campoMedido(r) {
			t.Errorf("campoMedido(%q) aceitou o vizinho de um placeholder", r)
		}
	}
	for _, b := range []string{
		"/js/app.js:1",
		"10.0.0.5:6379",
		"s3://backup-prod",
		"GET /rest/v1/usuarios: 812 linhas",
		"conta AWS 551234567890, user/deploy",
		"a base inteira",
	} {
		if !campoMedido(b) {
			t.Errorf("campoMedido(%q) recusou uma medição legítima", b)
		}
	}
}

func TestTetoNaoEncostaEmAchadoQueNaoEDeSegredo(t *testing.T) {
	casos := map[string]bool{
		`{"kind":"finding","ftype":"segredo-no-front"}`:      true,
		`{"kind":"finding","ftype":"git-segredo-historico"}`: true,
		`{"kind":"finding","ftype":"lfi-credencial"}`:        true,
		`{"kind":"finding","ftype":"login-fraco"}`:           true,
		`{"kind":"cred","user":"admin"}`:                     true,
		`{"kind":"finding","ftype":"csrf-token-ausente"}`:    false,
		`{"kind":"finding","ftype":"idor-usuario"}`:          false,
		`{"kind":"finding","ftype":"sqli-tempo"}`:            false,
		`não é json`: false,
		``:           false,
	}
	for achado, quero := range casos {
		if got := ehAchadoDeSegredo(achado); got != quero {
			t.Errorf("ehAchadoDeSegredo(%q) = %v, queria %v", achado, got, quero)
		}
	}
}

func TestVereditoImprimeDeOndeEhOQueFazESeFoiValidado(t *testing.T) {
	v := &Veredito{
		Status: "provavel", Porque: "chave anon do Supabase",
		SevSugerida: "low",
		Segredo: &Segredo{
			Onde:     "/assets/app.4f2c.js linha 1",
			OQueAbre: "REST do Supabase do projeto xyz",
			Validado: "nao-validado",
		},
	}
	r := &Resposta{Backend: "comando", DurMS: 12}

	var linha bytes.Buffer
	sj := NovaSaida(true)
	sj.w = &linha
	sj.texto = &bytes.Buffer{}
	sj.Veredito(v, r)
	var got map[string]any
	if err := json.Unmarshal(linha.Bytes(), &got); err != nil {
		t.Fatalf("a linha do veredito não é JSON: %v (%s)", err, linha.String())
	}
	seg, ok := got["segredo"].(map[string]any)
	if !ok {
		t.Fatalf("a linha não carrega o objeto segredo: %s", linha.String())
	}
	for _, campo := range []string{"onde", "o_que_abre", "validado"} {
		if s, _ := seg[campo].(string); s == "" {
			t.Errorf("a linha do veredito não carrega %q: %s", campo, linha.String())
		}
	}

	var tela bytes.Buffer
	st := NovaSaida(false)
	st.w = &bytes.Buffer{}
	st.texto = &tela
	st.Veredito(v, r)
	for _, rotulo := range []string{"de onde:", "o que abre:", "validado:"} {
		if !strings.Contains(tela.String(), rotulo) {
			t.Errorf("o texto do veredito não tem o rótulo %q:\n%s", rotulo, tela.String())
		}
	}
	if !strings.Contains(tela.String(), "/assets/app.4f2c.js linha 1") {
		t.Errorf("o texto não diz de onde o segredo é:\n%s", tela.String())
	}
}

func TestClassesForaDeEscopoChegamAoPromptDeSistema(t *testing.T) {
	a := analistaDeTeste(t)
	a.cfg.Politica.ClassesForaDeEscopo = []string{"self-XSS de laboratório"}
	s := a.personalidade()
	if !strings.Contains(s, "O QUE VOCÊ REPROVA DE SAÍDA") || !strings.Contains(s, "self-XSS de laboratório") {
		t.Error("a lista de classes fora de escopo não chegou ao prompt")
	}
	a.cfg.Politica.ClassesForaDeEscopo = nil
	if strings.Contains(a.personalidade(), "O QUE VOCÊ REPROVA DE SAÍDA") {
		t.Error("cabeçalho órfão: a seção apareceu com a lista vazia")
	}
}

func TestSegredosPublicosDaPoliticaChegamAoPrompt(t *testing.T) {
	a := analistaDeTeste(t)
	a.cfg.Politica.SegredosPublicos = []string{
		"chave anon do Supabase", "publishable key do Stripe",
	}
	p := a.promptValidar(`{"ftype":"segredo-no-front"}`, "(nada)")
	for _, x := range []string{"chave anon do Supabase", "publishable key do Stripe"} {
		if !strings.Contains(p, x) {
			t.Errorf("o catálogo não chegou ao prompt de validar: falta %q", x)
		}
	}
	a.cfg.Politica.SegredosPublicos = nil
	vazio := a.promptValidar(`{"ftype":"segredo-no-front"}`, "(nada)")
	if strings.Contains(vazio, "Públicas por desenho") {
		t.Error("cabeçalho órfão: a lista apareceu vazia")
	}
	if !strings.Contains(a.personalidade(), "SEGREDO ENCONTRADO") {
		t.Error("lista vazia desligou a regra — ela é embutida, não configurável")
	}
}

func TestSegredosPublicosTemPadraoSeguro(t *testing.T) {
	c := ConfigPadrao()
	if len(c.Politica.SegredosPublicos) == 0 {
		t.Fatal("o padrão veio vazio — cada linha dessa lista é um relatório que já queimou credibilidade")
	}
	junto := strings.ToLower(strings.Join(c.Politica.SegredosPublicos, "\n"))
	for _, esperado := range []string{"supabase", "stripe", "sentry", "oauth"} {
		if !strings.Contains(junto, esperado) {
			t.Errorf("o padrão não cita %q", esperado)
		}
	}
}

func TestSegredosPublicosVemDoArquivoDeConfig(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "analista.json")
	conteudo := `{"schema":1,"politica":{"segredos_publicos":["DSN do Sentry"]}}`
	if err := os.WriteFile(p, []byte(conteudo), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := CarregarConfig(p, true)
	if err != nil {
		t.Fatalf("o campo não existe na struct: %v", err)
	}
	if len(c.Politica.SegredosPublicos) != 1 || c.Politica.SegredosPublicos[0] != "DSN do Sentry" {
		t.Errorf("a lista não veio do arquivo: %+v", c.Politica.SegredosPublicos)
	}
}

func TestBruteDeServicoNaoERebaixadoComoOFormbrute(t *testing.T) {
	casos := map[string]string{
		"mysqlbrute: o MySQL aceitou o par":      `{"kind":"finding","ftype":"mysql-credencial-fraca","sev":"crit","title":"credencial de MYSQL adivinhada por brute force","detail":"root : trustno1 em 10.0.0.5:3306 — (confirmado por repetição e controle negativo)"}`,
		"smbbrute: o SMB aceitou o par":          `{"kind":"finding","ftype":"smb-credencial-fraca","sev":"crit","detail":"backup : princess (confirmado por repetição e controle negativo)"}`,
		"telnetbrute: o Telnet aceitou o par":    `{"kind":"finding","ftype":"telnet-credencial-fraca","sev":"crit","detail":"operador : monkey (confirmado por repetição e controle negativo)"}`,
		"ftpbrute: o FTP aceitou o par":          `{"kind":"finding","ftype":"ftp-credencial-fraca","sev":"crit","detail":"backup : princess (confirmado por repetição e controle negativo)"}`,
		"mysqlbrute: autenticou com senha VAZIA": `{"kind":"finding","ftype":"mysql-sem-senha","sev":"crit","detail":"root : em 10.0.0.5:3306"}`,
	}
	for nome, achado := range casos {
		a := analistaComResposta(t, `{"status":"confirmado","confianca":0.9,
		  "porque":"o serviço aceitou o par; a medição é o próprio achado",
		  "sev_sugerida":"crit"}`)
		v, err := a.Validar(context.Background(), achado, "(nada)")
		if err != nil {
			t.Fatalf("%s: %v", nome, err)
		}
		if v.SevSugerida != "crit" || v.Status != "confirmado" {
			t.Errorf("%s: rebaixado para status=%q sev=%q — %s", nome, v.Status, v.SevSugerida, v.Porque)
		}
	}
}

func TestOTetoContinuaValendoParaOQueOBruteNaoProvou(t *testing.T) {
	a := analistaComResposta(t, `{"status":"confirmado","confianca":0.9,
	  "porque":"achei uma chave no bundle","sev_sugerida":"crit"}`)
	v, err := a.Validar(context.Background(),
		`{"kind":"finding","ftype":"supabase-exposto","sev":"med","detail":"SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiJ9"}`,
		"(nada)")
	if err != nil {
		t.Fatal(err)
	}
	if v.SevSugerida == "crit" || v.Status == "confirmado" {
		t.Errorf("a chave anon sem medição escapou do teto: status=%q sev=%q", v.Status, v.SevSugerida)
	}
}
