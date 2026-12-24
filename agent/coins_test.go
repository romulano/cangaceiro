package agent

import "testing"

func TestCanonTecnica(t *testing.T) {
	cases := map[string]string{
		"SQLi":            "injecao-sql",
		"SQL Injection":   "injecao-sql",
		"sql-injection":   "injecao-sql",
		"sql_injection":   "injecao-sql",
		"injecao-sql":     "injecao-sql",
		"LFI":             "lfi-rfi",
		"path traversal":  "lfi-rfi",
		"IDOR":            "controle-de-acesso",
		"privesc":         "controle-de-acesso",
		"mass-assignment": "controle-de-acesso",
		"JWT":             "sessao-jwt",
		"auth bypass":     "autenticacao",
		"RCE":             "rce",
		"command injection": "rce",
		"recon":           "recon",
		"Fingerprint":     "recon",
		"cloud":           "nuvem",
		"":                "outros",
		"   ":             "outros",
		"banana":          "outros",
		"other":           "outros",
	}
	for in, want := range cases {
		if got := canonTecnica(in); got != want {
			t.Errorf("canonTecnica(%q) = %q; quero %q", in, got, want)
		}
	}
}

func hasTec(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

func TestCoinsGastaDevolveSuspende(t *testing.T) {
	old := maxFrenteCoins
	maxFrenteCoins = 3
	defer func() { maxFrenteCoins = old }()

	m := &Mission{}
	// 3 rodadas martelando a MESMA técnica sem produzir nada → zera.
	for i := 0; i < 3; i++ {
		m.settleCoins(map[string]bool{"injecao-sql": true}, nil)
	}
	if got := m.coinsOf("injecao-sql"); got != 0 {
		t.Fatalf("após 3 rodadas secas, injecao-sql deveria estar em 0; veio %d", got)
	}
	if !hasTec(m.starved, "injecao-sql") {
		t.Fatalf("injecao-sql zerada deveria estar em starved; starved=%v", m.starved)
	}

	// Diversificar (técnica diferente) devolve 1 moeda à zerada e tira do starved.
	m.settleCoins(map[string]bool{"ssrf": true}, nil)
	if got := m.coinsOf("injecao-sql"); got != 1 {
		t.Fatalf("diversificar deveria devolver 1 à injecao-sql (→1); veio %d", got)
	}
	if got := m.coinsOf("ssrf"); got != 2 {
		t.Fatalf("ssrf despachada seca deveria cair p/ 2; veio %d", got)
	}
	if len(m.starved) != 0 {
		t.Fatalf("starved deveria esvaziar após devolução; veio %v", m.starved)
	}
}

func TestCoinsProducaoNaoGasta(t *testing.T) {
	old := maxFrenteCoins
	maxFrenteCoins = 3
	defer func() { maxFrenteCoins = old }()

	m := &Mission{}
	// Técnica despachada QUE PRODUZIU algo novo não gasta moeda.
	m.settleCoins(map[string]bool{"injecao-sql": true}, map[string]bool{"injecao-sql": true})
	if got := m.coinsOf("injecao-sql"); got != maxFrenteCoins {
		t.Fatalf("técnica produtiva não deveria gastar; saldo %d, queria %d", got, maxFrenteCoins)
	}
}

func TestCoinsReconIsenta(t *testing.T) {
	old := maxFrenteCoins
	maxFrenteCoins = 3
	defer func() { maxFrenteCoins = old }()

	m := &Mission{}
	for i := 0; i < 5; i++ {
		m.settleCoins(map[string]bool{"recon": true}, nil)
	}
	if got := m.coinsOf("recon"); got != maxFrenteCoins {
		t.Fatalf("recon é isenta e nunca gasta; saldo %d, queria %d", got, maxFrenteCoins)
	}
	if len(m.starved) != 0 {
		t.Fatalf("recon nunca entra em starved; veio %v", m.starved)
	}
}

func TestStepSemTecnicaCaiEmOutros(t *testing.T) {
	var s Step // Tecnica vazia
	if got := canonTecnica(s.Tecnica); got != "outros" {
		t.Fatalf("Step sem tecnica deveria canonizar para 'outros'; veio %q", got)
	}
}
