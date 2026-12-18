package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func jwtHS256(t *testing.T, cab, corpo map[string]any, segredo string) string {
	t.Helper()
	c, _ := json.Marshal(cab)
	p, _ := json.Marshal(corpo)
	cb, pb := b64enc(c), b64enc(p)
	assin, ok := assinarHMAC("HS256", cb, pb, segredo)
	if !ok {
		t.Fatal("não consegui assinar")
	}
	return cb + "." + pb + "." + assin
}

func TestDecodificarLeCabecalhoEPayload(t *testing.T) {
	tk := jwtHS256(t, map[string]any{"alg": "HS256", "typ": "JWT"},
		map[string]any{"sub": "1", "role": "user"}, "s3cr3t")
	got, err := decodificar("Bearer " + tk)
	if err != nil {
		t.Fatal(err)
	}
	if got.alg() != "HS256" {
		t.Errorf("alg = %q", got.alg())
	}
	if got.Corpo["role"] != "user" {
		t.Errorf("payload errado: %v", got.Corpo)
	}
	if strings.HasPrefix(got.Bruto, "Bearer") {
		t.Errorf("o prefixo Bearer ficou no token: %q", got.Bruto)
	}
}

func TestDecodificarRecusaOQueNaoEJWT(t *testing.T) {
	for _, s := range []string{"", "abc", "a.b", "a.b.c.d", "@@@.@@@.@@@"} {
		if _, err := decodificar(s); err == nil {
			t.Errorf("aceitou %q como JWT", s)
		}
	}
}

func TestConfereHMAC(t *testing.T) {
	tk := jwtHS256(t, map[string]any{"alg": "HS256"}, map[string]any{"a": 1}, "banana")
	got, _ := decodificar(tk)
	if !got.confereHMAC("banana") {
		t.Error("o segredo certo não conferiu")
	}
	if got.confereHMAC("bananas") {
		t.Error("um segredo errado conferiu")
	}
}

func TestConferenciaUsaAsPartesCruas(t *testing.T) {
	cru := b64enc([]byte(`{"typ":"JWT","alg":"HS256"}`))
	corpo := b64enc([]byte(`{"sub":"1"}`))
	assin, _ := assinarHMAC("HS256", cru, corpo, "k")
	got, err := decodificar(cru + "." + corpo + "." + assin)
	if err != nil {
		t.Fatal(err)
	}
	if !got.confereHMAC("k") {
		t.Error("a conferência reserializou o JSON e quebrou a assinatura")
	}
}

func TestForjarCobreAsQuatroGrafiasDeNone(t *testing.T) {
	tk := jwtHS256(t, map[string]any{"alg": "HS256"}, map[string]any{"a": 1}, "k")
	got, _ := decodificar(tk)
	nones := map[string]bool{}
	for _, v := range forjar(got, "") {
		if !strings.HasPrefix(v.Nome, "alg=") {
			continue
		}
		alg := strings.TrimPrefix(v.Nome, "alg=")
		nones[alg] = true
		if !strings.HasSuffix(v.Token, ".") {
			t.Errorf("%s: token com assinatura: %q", v.Nome, v.Token)
		}
	}
	for _, q := range []string{"none", "None", "NONE", "nOnE"} {
		if !nones[q] {
			t.Errorf("grafia %q não foi testada", q)
		}
	}
}

func TestForjarNaoEstragaOTokenOriginal(t *testing.T) {
	tk := jwtHS256(t, map[string]any{"alg": "HS256"}, map[string]any{"a": 1}, "k")
	got, _ := decodificar(tk)
	forjar(got, "")
	if got.alg() != "HS256" {
		t.Errorf("o alg do token original virou %q depois da forja", got.alg())
	}
	if !got.confereHMAC("k") {
		t.Error("o token original deixou de conferir depois da forja")
	}
}

func TestAssinaturaAdulteradaEDiferente(t *testing.T) {
	tk := jwtHS256(t, map[string]any{"alg": "HS256"}, map[string]any{"a": 1}, "k")
	got, _ := decodificar(tk)
	achou := false
	for _, v := range forjar(got, "") {
		if v.Nome != "assinatura adulterada" {
			continue
		}
		achou = true
		if v.Token == got.Bruto {
			t.Fatal("a variante adulterada é idêntica ao token original")
		}
		novo, err := decodificar(v.Token)
		if err != nil {
			t.Fatal(err)
		}
		if novo.confereHMAC("k") {
			t.Error("a assinatura adulterada ainda confere com o segredo certo")
		}
	}
	if !achou {
		t.Error("a variante de assinatura adulterada não foi gerada")
	}
}

func TestConfusaoSoComRSAEChavePublica(t *testing.T) {
	hs := jwtHS256(t, map[string]any{"alg": "HS256"}, map[string]any{"a": 1}, "k")
	got, _ := decodificar(hs)
	for _, v := range forjar(got, "-----BEGIN PUBLIC KEY-----\nxxx\n-----END PUBLIC KEY-----\n") {
		if strings.Contains(v.Nome, "confusão") {
			t.Error("montou confusão de algoritmo a partir de um token HS256")
		}
	}

	rs := b64enc([]byte(`{"alg":"RS256"}`)) + "." + b64enc([]byte(`{"a":1}`)) + ".ZmFrZQ"
	got2, err := decodificar(rs)
	if err != nil {
		t.Fatal(err)
	}
	if len(forjar(got2, "")) > 0 {
		for _, v := range forjar(got2, "") {
			if strings.Contains(v.Nome, "confusão") {
				t.Error("montou confusão sem a chave pública")
			}
		}
	}
	pub := "-----BEGIN PUBLIC KEY-----\nMIIBIjAN\n-----END PUBLIC KEY-----\n"
	achou := false
	for _, v := range forjar(got2, pub) {
		if !strings.Contains(v.Nome, "confusão") {
			continue
		}
		achou = true
		novo, err := decodificar(v.Token)
		if err != nil {
			t.Fatal(err)
		}
		if novo.alg() != "HS256" {
			t.Errorf("a confusão não trocou o alg: %q", novo.alg())
		}
		if !novo.confereHMAC(pub) {
			t.Error("o token da confusão não foi assinado com a chave pública")
		}
	}
	if !achou {
		t.Error("a confusão RS256→HS256 não foi montada")
	}
}

func TestRevisarClaims(t *testing.T) {
	cru := b64enc([]byte(`{"alg":"HS256","kid":"../../dev/null","jku":"https://mal.example/k.json"}`))
	corpo := b64enc([]byte(`{"sub":"1"}`))
	got, err := decodificar(cru + "." + corpo + ".x")
	if err != nil {
		t.Fatal(err)
	}
	tipos := map[string]bool{}
	for _, a := range revisarClaims(got) {
		tipos[a.Ftype] = true
	}
	for _, q := range []string{"jwt-sem-expiracao", "jwt-chave-remota", "jwt-kid-caminho"} {
		if !tipos[q] {
			t.Errorf("aviso %q não foi emitido: %v", q, tipos)
		}
	}
	limpo := jwtHS256(t, map[string]any{"alg": "HS256"},
		map[string]any{"sub": "1", "exp": 4102444800.0}, "k")
	l, _ := decodificar(limpo)
	if avisos := revisarClaims(l); len(avisos) != 0 {
		t.Errorf("token bem formado gerou avisos: %+v", avisos)
	}
}

func TestOraculoComparaComMargem(t *testing.T) {
	bom := resposta{status: 200, tam: 4000}
	if !bom.igual(resposta{status: 200, tam: 4100}) {
		t.Error("100 bytes de diferença em 4000 foram tratados como resposta diferente")
	}
	if bom.igual(resposta{status: 200, tam: 9000}) {
		t.Error("5 kB de diferença passaram como igual")
	}
	if bom.igual(resposta{status: 401, tam: 4000}) {
		t.Error("status diferente passou como igual")
	}
	pequena := resposta{status: 200, tam: 12}
	if !pequena.igual(resposta{status: 200, tam: 30}) {
		t.Error("a margem mínima não se aplicou a uma resposta pequena")
	}
}

func TestForjarAlgDesconhecidoEKid(t *testing.T) {
	semKid := jwtHS256(t, map[string]any{"alg": "HS256"}, map[string]any{"a": 1}, "k")
	g1, _ := decodificar(semKid)
	viuDesc := false
	for _, v := range forjar(g1, "") {
		if strings.HasPrefix(v.Nome, "alg desconhecido") {
			viuDesc = true
			if !strings.HasSuffix(v.Token, ".") {
				t.Errorf("alg desconhecido devia ir sem assinatura: %q", v.Token)
			}
		}
		if strings.HasPrefix(v.Nome, "kid") {
			t.Errorf("forjou vetor de kid num token SEM kid: %s", v.Nome)
		}
	}
	if !viuDesc {
		t.Error("nenhuma variante de alg desconhecido foi gerada")
	}

	comKid := jwtHS256(t, map[string]any{"alg": "HS256", "kid": "1"}, map[string]any{"a": 1}, "k")
	g2, _ := decodificar(comKid)
	viuTrav, viuSQLi := false, false
	for _, v := range forjar(g2, "") {
		if strings.Contains(v.Nome, "dev/null") {
			viuTrav = true
			nv, err := decodificar(v.Token)
			if err != nil || !nv.confereHMAC("") {
				t.Errorf("kid→/dev/null devia conferir com segredo vazio: %v", err)
			}
		}
		if strings.Contains(v.Nome, "SQLi") {
			viuSQLi = true
			nv, _ := decodificar(v.Token)
			if !nv.confereHMAC("jwtprobe") {
				t.Error("kid SQLi devia conferir com o segredo 'jwtprobe'")
			}
		}
	}
	if !viuTrav || !viuSQLi {
		t.Errorf("faltou vetor de kid: traversal=%v sqli=%v", viuTrav, viuSQLi)
	}
}
