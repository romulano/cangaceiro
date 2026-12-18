package main

import (
	"fmt"
	"testing"
)

func corpo302(host string) []byte {
	return []byte(fmt.Sprintf(`<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head>
<title>302 Found</title>
</head><body>
<h1>Found</h1>
<p>The document has moved <a href="https://%s/">here</a>.</p>
<hr>
</body></html>
`, host))
}

func TestCatchAllComHostRefletidoCaiNaBaseline(t *testing.T) {
	f := &fuzzer{o: &options{}}
	for _, p := range []string{
		"vhostfuzz-nao-existe-a1b2.artiumsolucoes.com.br",
		"zz9-inexistente-c3d4.artiumsolucoes.com.br",
		"nope-e5f6-vhostfuzz.artiumsolucoes.com.br",
	} {
		f.baseline = append(f.baseline, sigOf(302, corpo302(p), p))
	}

	for _, nome := range []string{
		"zaq.artiumsolucoes.com.br",
		"z-log.artiumsolucoes.com.br",
		"wwwchat.artiumsolucoes.com.br",
		"a.artiumsolucoes.com.br",
		"um-subdominio-bem-mais-comprido.artiumsolucoes.com.br",
	} {
		s := sigOf(302, corpo302(nome), nome)
		if !f.isBaseline(s) {
			t.Errorf("%s escapou da baseline (len %d, nlen %d) — é o catch-all de novo",
				nome, s.length, s.nlength)
		}
	}
}

func TestVhostRealNaoEhConfundidoComBaseline(t *testing.T) {
	f := &fuzzer{o: &options{}}
	base := "nao-existe-a1b2.alvo.lab"
	f.baseline = append(f.baseline, sigOf(302, corpo302(base), base))

	real := "painel.alvo.lab"
	corpo := []byte("<html><head><title>Painel Interno</title></head><body>" +
		"<form action=/login method=post><input name=user><input name=pass></form></body></html>")
	if f.isBaseline(sigOf(200, corpo, real)) {
		t.Error("página real entrou como baseline — vhost perdido é o erro caro deste programa")
	}
}

func TestNormalizeNaoApagaRotuloSolto(t *testing.T) {
	corpo := []byte("bem-vindo ao servidor de mail da empresa")
	got := string(normalizeBody(corpo, "mail.alvo.lab"))
	if got != string(corpo) {
		t.Errorf("normalizeBody comeu o rótulo solto: %q", got)
	}
}

func corpoNetlify(ulid string) []byte {
	return []byte("Not Found - Request ID: " + ulid)
}

func TestCatchAllComTokenAleatorioCaiNaBaseline(t *testing.T) {
	f := &fuzzer{o: &options{}}
	for i, p := range []string{
		"vhostfuzz-nao-existe-a1b2.nayracastro.com",
		"zz9-inexistente-c3d4.nayracastro.com",
		"nope-e5f6-vhostfuzz.nayracastro.com",
	} {
		ulid := []string{
			"01M25KG7W0ER63GXV53PCTS85P",
			"01M25KG8112E9J8ZQHR59CT11V",
			"01M25KGABCDEFGHJKMNPQRSTVW",
		}[i]
		f.baseline = append(f.baseline, sigOf(404, corpoNetlify(ulid), p))
	}

	for i, nome := range []string{
		"88.nayracastro.com",
		"auth.nayracastro.com",
		"ml.nayracastro.com",
		"partners.nayracastro.com",
		"um-subdominio-bem-mais-comprido.nayracastro.com",
	} {
		ulid := []string{
			"01M25KG7W0ER63GXV53PCTS85P",
			"ZMYKGHWERGXVPCTSPQRSTVWXYZ",
			"01234567890123456789012345",
			"01M25KG8112E9J8ZQHR59CT11V",
			"A1B2C3D4E5F6G7H8J9K0MNPQRS",
		}[i]
		s := sigOf(404, corpoNetlify(ulid), nome)
		if !f.isBaseline(s) {
			t.Errorf("%s escapou da baseline (len %d, nlen %d) — é o catch-all da Netlify de novo",
				nome, s.length, s.nlength)
		}
	}
}

func TestHashSegueIgnorandoDigitos(t *testing.T) {
	a := sigOf(200, []byte("<p>visitas: 41</p>"), "x.alvo.lab")
	b := sigOf(200, []byte("<p>visitas: 7215</p>"), "x.alvo.lab")
	if a.hash != b.hash {
		t.Error("hash passou a enxergar dígito — CSRF/timestamp volta a virar falso positivo")
	}
}
