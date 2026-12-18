package agent

import (
	"strings"
	"testing"
)

func TestHypothesisStyleDirectiveGradua(t *testing.T) {
	n0 := hypothesisStyleDirective(0, false)
	n1 := hypothesisStyleDirective(1, false)
	n2 := hypothesisStyleDirective(2, false)
	if n0 == n1 || n1 == n2 || n0 == n2 {
		t.Fatal("os três níveis de estilo deveriam produzir textos distintos")
	}
	if !strings.Contains(n0, "CURTAS") || !strings.Contains(n0, "LARGURA") {
		t.Errorf("nível 0 deveria pedir hipóteses curtas/largura; veio: %s", n0)
	}
	if !strings.Contains(n2, "ENCADEADA") || !strings.Contains(n2, "HISTÓRICO") {
		t.Errorf("nível 2 deveria pedir hipóteses encadeadas com histórico; veio: %s", n2)
	}
	if hypothesisStyleDirective(2, true) == n2 {
		t.Error("a versão em zh deveria diferir da versão em pt")
	}
}

func TestHypothesisLedgerSummary(t *testing.T) {
	m := &Mission{attempts: []hypAttempt{
		{text: "RCE via /workspace command injection (campo command)", count: 1, raw: 1, lastVerdict: "confirmada"},
		{text: "kube-apiserver 6443 aceita acesso anônimo", count: 1, raw: 1, lastVerdict: "refutada"},
		{text: "brute-force de senha SSH para root", count: maxHypAttempts, raw: maxRawAttempts},
	}}
	out := m.hypothesisLedgerSummary()
	for _, want := range []string{
		"HISTÓRICO DE HIPÓTESES", "CONFIRMADAS", "REFUTADAS", "ESGOTADAS",
		"RCE via /workspace", "6443", "brute-force de senha SSH",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("o ledger deveria conter %q; veio:\n%s", want, out)
		}
	}
	if s := (&Mission{}).hypothesisLedgerSummary(); s != "" {
		t.Errorf("sem hipóteses tentadas o ledger deveria ser vazio; veio: %q", s)
	}
}
