package agent

import "testing"

func TestLedgerCapaReexecucao(t *testing.T) {
	m := &Mission{}
	a := "O access-token é um JWT decodificável cujo header revela o alg (HS256/RS256/none/kid/jku) e cujo payload tem claims de perfil/role que podem ser forjadas."
	b := "O access-token é um JWT decodificável cujo header revela o alg (HS256/RS256/none/kid/jku) e cujo payload tem claims de perfil/role forjáveis."
	c := "O access-token é um JWT decodificável cujo header revela o alg (HS256/RS256/none/kid/jku) e cujo payload tem claims de perfil/role que podem ser forjadas (reescrita 3)."

	if m.hypCount(a) != 0 {
		t.Fatalf("ledger deveria começar vazio")
	}
	m.recordHyp(a)
	if m.hypCount(a) != 1 {
		t.Fatalf("após 1 despacho, hypCount = 1; veio %d", m.hypCount(a))
	}
	if m.hypCount(b) != 1 {
		t.Fatalf("reescrita quase-literal deveria casar no ledger; hypCount=%d", m.hypCount(b))
	}
	m.recordHyp(b)
	if len(m.attempts) != 1 {
		t.Fatalf("o ledger deveria ter 1 entrada (não duplicar reescritas); tem %d", len(m.attempts))
	}
	if got := m.hypCount(c); got < maxHypAttempts {
		t.Fatalf("após 2 despachos (orig + recheck), hypCount deveria atingir o teto %d; veio %d", maxHypAttempts, got)
	}
}

func TestSameGoalNaoFundeDistintas(t *testing.T) {
	pares := [][2]string{
		{
			"Capturar o JWT REAL completo e todos os Set-Cookie do login bem-sucedido.",
			"IDOR em /api/pessoa/{id}: trocar o id próprio por id vizinho com o token real.",
		},
		{
			"Forjar JWT HS256 com alg=none contra certidao-backend/api/user.",
			"Upload sem validação de tipo em /api/file permite subir um webshell e obter RCE.",
		},
		{
			"siccau-teste2 e servicos-teste2 são o gateway/SSO que valida os cookies.",
			"Os bundles JS dos frontends Angular expõem as rotas reais das APIs.",
		},
		{
			"Há IDOR em /api/users/{id} acessível com o cookie de leigo.",
			"Há upload sem validação de tipo em /api/upload que permite subir um webshell.",
		},
	}
	for i, p := range pares {
		if sameGoal(p[0], p[1]) {
			t.Errorf("par %d: hipóteses distintas fundidas pelo ledger (sameGoal):\n  A=%s\n  B=%s", i, p[0], p[1])
		}
	}
}

func TestLedgerReleaseSemVeredito(t *testing.T) {
	m := &Mission{}
	h := "A SQLi confirmada permite ler credenciais via UNION SELECT e escalar o leigo a admin."

	m.recordHyp(h)
	m.recordHyp(h)
	if got := m.hypCount(h); got < maxHypAttempts {
		t.Fatalf("setup: esperava hypCount >= %d após 2 despachos, veio %d", maxHypAttempts, got)
	}

	m.releaseHyp(h)
	m.releaseHyp(h)
	if got := m.hypCount(h); got != 0 {
		t.Fatalf("2 despachos SEM veredito deveriam zerar o ledger (hipótese nunca foi de fato validada/refutada); hypCount=%d", got)
	}

	m.releaseHyp(h)
	if got := m.hypCount(h); got != 0 {
		t.Fatalf("releaseHyp não deveria deixar o ledger negativo; hypCount=%d", got)
	}

	m.recordHyp(h)
	if got := m.hypCount(h); got != 1 {
		t.Fatalf("após 1 despacho concluído, hypCount deveria ser 1; veio %d", got)
	}
}

func TestLedgerRawNuncaDecresce(t *testing.T) {
	m := &Mission{}
	h := "Upload em rrt-backend aceita webshell PHP via campo multipart ainda não testado."

	for i := 0; i < maxRawAttempts; i++ {
		m.recordHyp(h)
		m.releaseHyp(h)
	}
	if got := m.hypCount(h); got != 0 {
		t.Fatalf("todas as tentativas foram liberadas (sem veredito); hypCount deveria ser 0, veio %d", got)
	}
	if got := m.hypRaw(h); got != maxRawAttempts {
		t.Fatalf("hypRaw deveria somar TODO despacho (%d), mesmo os liberados; veio %d", maxRawAttempts, got)
	}
}

func TestHasVerdict(t *testing.T) {
	cases := []struct {
		name string
		text string
		want bool
	}{
		{"confirmada", "CONFIRMADA — o endpoint vaza dados de terceiros.", true},
		{"confirmado (masc)", "CONFIRMADO: o parâmetro aceita SQL arbitrário.", true},
		{"refutada", "REFUTADA — o endpoint exige o papel admin de verdade.", true},
		{"parcial", "PARCIAL — confirmei em um backend, o outro ainda não testei.", true},
		{"parcialmente", "Confirmado PARCIALMENTE: falta testar o segundo endpoint.", true},
		{"inconclusivo", "INCONCLUSIVO — não deu para chegar a um teste decisivo.", true},
		{"inconclusiva (fem)", "INCONCLUSIVA: o ambiente não respondeu de forma estável.", true},
		{"chines confirma", "证实：该端点返回了其他用户的数据。", true},
		{"chines refuta", "推翻：该假设不成立。", true},
		{"vazio (orçamento esgotado sem resposta final)", "", false},
		{"narracao sem veredito (o bug real)", "Agora vou esgotar /api/usuario/filter com variações de método/corpo antes de concluir.", false},
		{"minusculo nao conta (regra e em CAIXA ALTA)", "confirmada, mas em minúsculo não deveria casar aqui.", false},
	}
	for _, c := range cases {
		if got := hasVerdict(c.text); got != c.want {
			t.Errorf("%s: hasVerdict(%q) = %v, quer %v", c.name, c.text, got, c.want)
		}
	}
}

func TestObjectiveMetIn(t *testing.T) {
	cases := []struct {
		name string
		text string
		want bool
	}{
		{"marcador PT", "CONFIRMADA — li a flag via SQLi. OBJETIVO CUMPRIDO: secret.message=abc, /done status:true.", true},
		{"marcador ZH", "证实:通过 SQLi 读到了 flag。目标达成:secret.message=abc。", true},
		{"so veredito, sem marcador (primitiva confirmada)", "CONFIRMADA — RCE confirmado, mas a flag ainda não foi lida.", false},
		{"palavra objetivo corriqueira nao casa", "O objetivo da missão segue em aberto; próximo teste é LFI.", false},
		{"vazio", "", false},
		{"minusculo nao casa (frase e em CAIXA ALTA)", "objetivo cumprido em minúsculo não deve casar.", false},
	}
	for _, c := range cases {
		if got := objectiveMetIn(c.text); got != c.want {
			t.Errorf("%s: objectiveMetIn(%q) = %v, quer %v", c.name, c.text, got, c.want)
		}
	}
}

func TestRoundProgress(t *testing.T) {
	cases := []struct {
		newFinding, fresh, want bool
		name                    string
	}{
		{true, false, true, "achado novo sempre é progresso"},
		{false, true, true, "hipótese inédita é progresso (exploração)"},
		{true, true, true, "ambos"},
		{false, false, false, "re-rodar terreno velho sem achado = estagnação (ainda que surja ativo)"},
	}
	for _, c := range cases {
		if got := roundIsProgress(c.newFinding, c.fresh); got != c.want {
			t.Errorf("%s: roundIsProgress(%v,%v)=%v, quer %v", c.name, c.newFinding, c.fresh, got, c.want)
		}
	}
}
