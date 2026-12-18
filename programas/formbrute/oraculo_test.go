package main

import (
	"context"
	"testing"
)

func baseFalha() Base {
	corpoFalha := "<html><body><form><input type=password></form><p>Credenciais inválidas</p></body></html>"
	s := SimHash([]byte(corpoFalha))
	return Base{
		Status:   map[int]bool{200: true},
		Locais:   map[string]bool{"": true},
		Cookies:  map[string]bool{"PHPSESSID": true},
		Sims:     []uint64{s},
		TemSenha: true,
		Erro:     "credenciais inválidas",
		Estavel:  true,
		N:        3,
	}
}

func resposta(status int, corpo, local string, cookies ...string) *Resposta {
	return &Resposta{
		Status: status, Tam: len(corpo), Sim: SimHash([]byte(corpo)),
		Local: local, TemSenha: temCampoSenha(corpo), Cookies: cookies, Corpo: corpo,
	}
}

func TestVereditoFalhaRepetidaNaoEhAcerto(t *testing.T) {
	b := &bruteforce{o: opcoes{limiar: 6}, base: baseFalha()}
	r := resposta(200, "<html><body><form><input type=password></form><p>Credenciais inválidas</p></body></html>", "", "PHPSESSID")
	if ok, m := b.veredito(r); ok {
		t.Fatalf("falha idêntica virou acerto: %s", m)
	}
}

func TestVereditoMensagemDeErroSumiu(t *testing.T) {
	b := &bruteforce{o: opcoes{limiar: 6}, base: baseFalha()}
	r := resposta(200, "<html><body>Bem-vindo, admin</body></html>", "")
	ok, m := b.veredito(r)
	if !ok {
		t.Fatal("sumiço da mensagem de erro deveria ser acerto")
	}
	if m == "" {
		t.Fatal("acerto sem motivo declarado")
	}
}

func TestVereditoRedirect(t *testing.T) {
	b := &bruteforce{o: opcoes{limiar: 6}, base: baseFalha()}
	if ok, _ := b.veredito(resposta(302, "", "/painel")); !ok {
		t.Fatal("redirect novo deveria ser acerto")
	}
}

func TestVereditoIgnoraBloqueioEErroDeServidor(t *testing.T) {
	b := &bruteforce{o: opcoes{limiar: 6}, base: baseFalha()}
	for _, st := range []int{429, 500, 502, 503} {
		if ok, m := b.veredito(resposta(st, "Too many requests", "")); ok {
			t.Fatalf("status %d virou acerto: %s", st, m)
		}
	}
	if b.suspeita != 4 {
		t.Fatalf("respostas de bloqueio não contabilizadas: %d", b.suspeita)
	}
}

func TestVereditoBaseInstavelNaoUsaImpressao(t *testing.T) {
	base := baseFalha()
	base.Erro = ""
	base.Estavel = false
	b := &bruteforce{o: opcoes{limiar: 6}, base: base}
	r := resposta(200, "<html><body><form><input type=password></form>token 8f2a91 - tente de novo</body></html>", "", "PHPSESSID")
	if ok, m := b.veredito(r); ok {
		t.Fatalf("corpo diferente em base instável virou acerto: %s", m)
	}
}

func TestVereditoForcadoPorFlag(t *testing.T) {
	b := &bruteforce{o: opcoes{limiar: 6, falha: "Senha errada"}, base: baseFalha()}
	if ok, _ := b.veredito(resposta(200, "Senha errada", "")); ok {
		t.Fatal("-F não respeitado")
	}
	if ok, _ := b.veredito(resposta(200, "qualquer outra coisa", "")); !ok {
		t.Fatal("-F deveria aceitar corpo sem a string de falha")
	}
	b2 := &bruteforce{o: opcoes{limiar: 6, sucesso: "Bem-vindo"}, base: baseFalha()}
	if ok, _ := b2.veredito(resposta(200, "Bem-vindo, admin", "")); !ok {
		t.Fatal("-S não respeitado")
	}
	if ok, _ := b2.veredito(resposta(302, "", "/painel")); ok {
		t.Fatal("-S deveria ignorar outros sinais")
	}
}

func TestGerarOrdemESemRepeticao(t *testing.T) {
	out := make(chan tentativa, 4096)
	gerar(context.Background(), []string{"admin"}, []string{"admin", "rockyou1"}, false, out)
	var todas []tentativa
	for tt := range out {
		todas = append(todas, tt)
	}
	if len(todas) == 0 {
		t.Fatal("nada gerado")
	}
	if todas[0] != (tentativa{"admin", "admin"}) {
		t.Fatalf("primeira tentativa deveria ser a derivada do usuário: %+v", todas[0])
	}
	visto := map[tentativa]bool{}
	for _, tt := range todas {
		if visto[tt] {
			t.Fatalf("tentativa repetida: %+v", tt)
		}
		visto[tt] = true
	}
	if !visto[tentativa{"admin", "rockyou1"}] {
		t.Fatal("senha da wordlist não foi gerada")
	}
}

func TestGerarSprayAlternaUsuarios(t *testing.T) {
	out := make(chan tentativa, 4096)
	gerar(context.Background(), []string{"a", "b"}, []string{"w1"}, true, out)
	var senhas []tentativa
	for tt := range out {
		if tt.senha == "w1" {
			senhas = append(senhas, tt)
		}
	}
	if len(senhas) != 2 || senhas[0].usuario != "a" || senhas[1].usuario != "b" {
		t.Fatalf("spray não alternou usuários: %+v", senhas)
	}
}
