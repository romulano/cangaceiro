package agent

import "testing"

func TestSimilarHypJWTReescrita(t *testing.T) {
	a := "O access-token é um JWT decodificável cujo header revela o alg (HS256/RS256/none/kid/jku) e cujo payload tem claims de perfil/role que podem ser forjadas."
	b := "O access-token é um JWT decodificável cujo header revela o alg (HS256/RS256/none/kid/jku) e cujo payload tem claims de perfil/role forjáveis."
	c := "O access-token é um JWT decodificável cujo header revela o alg (HS256/RS256/none/kid/jku) e cujo payload tem claims de perfil/role que podem ser forjadas"
	if !similarHyp(a, b) {
		t.Errorf("a e b (reescrita) deveriam ser ~duplicadas")
	}
	if !similarHyp(a, c) {
		t.Errorf("a e c (só muda pontuação) deveriam ser ~duplicadas")
	}
	if !similarHyp(b, c) {
		t.Errorf("b e c deveriam ser ~duplicadas")
	}
}

func TestSimilarHypDistintas(t *testing.T) {
	pares := [][2]string{
		{
			"O access-token é um JWT HS256 com segredo fraco que dá para quebrar e re-assinar com role=admin.",
			"Os backends expõem .git/config, .env ou /swagger que vazam código ou segredo.",
		},
		{
			"Há IDOR em /api/users/{id} acessível com o cookie de leigo.",
			"Há upload sem validação de tipo em /api/upload que permite subir um webshell.",
		},
		{
			"A porta 5432 (Postgres) está exposta num container da rede local.",
			"A porta 22 (SSH) está exposta com banner que revela a versão do OpenSSH.",
		},
	}
	for i, p := range pares {
		if similarHyp(p[0], p[1]) {
			t.Errorf("par %d: hipóteses distintas foram fundidas por engano:\n  A=%s\n  B=%s", i, p[0], p[1])
		}
	}
}

func TestSimilarHypCurtaExige(t *testing.T) {
	if similarHyp("abrir porta 80", "abrir porta 443") {
		t.Errorf("hipóteses curtas distintas não deveriam fundir")
	}
	if !similarHyp("enumerar rotas /api", " enumerar rotas /api ") {
		t.Errorf("mesma hipótese curta (só espaços) deveria bater")
	}
}
