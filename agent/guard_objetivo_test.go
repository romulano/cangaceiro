package agent

import (
	"strings"
	"testing"
)

// As REGRAS DO OPERADOR só entram quando há texto; quando entram, aparecem com
// cabeçalho de prioridade máxima e carregam o texto do operador verbatim.
func TestOperatorRules(t *testing.T) {
	m := &Mission{}
	if got := m.operatorRules(); got != "" {
		t.Fatalf("sem restrição deveria ser vazio, veio %q", got)
	}
	m.Restrictions = "  capturar as 2 flags (user+root); nada destrutivo  "
	got := m.operatorRules()
	if !strings.Contains(got, "REGRAS DO OPERADOR") {
		t.Errorf("faltou o cabeçalho de prioridade máxima: %q", got)
	}
	if !strings.Contains(got, "capturar as 2 flags (user+root); nada destrutivo") {
		t.Errorf("faltou o texto das restrições do operador: %q", got)
	}
}

// A diretriz do guard de objetivo deve nomear o objetivo, listar caminho(s) de flag e
// lembrar de encerrar via mission_complete quando a flag já estiver em mãos.
func TestObjectiveGuardDirective(t *testing.T) {
	d := objectiveGuardDirective(false, "capturar a flag em 10.0.0.5")
	for _, want := range []string{"GUARD DE OBJETIVO", "flag.txt", "mission_complete", "capturar a flag em 10.0.0.5", "DEDICADO"} {
		if !strings.Contains(d, want) {
			t.Errorf("diretriz não contém %q", want)
		}
	}
	if z := objectiveGuardDirective(true, "x"); !strings.Contains(z, "目标守卫") {
		t.Errorf("variante zh malformada: %q", z)
	}
}
