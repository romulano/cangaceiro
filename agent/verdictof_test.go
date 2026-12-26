package agent

import "testing"

// Regressão: verdictOf deve tomar o veredito declarado por ÚLTIMO (a conclusão),
// não o de menor índice. Antes, uma menção anterior em CAIXA ALTA (narração ou
// citação da hipótese) sobrepunha o veredito final.
func TestVerdictOf_UltimoVence(t *testing.T) {
	casos := []struct {
		name, text, want string
	}{
		{"só um", "no fim: CONFIRMADA", "confirmada"},
		{"refuta depois de confirma", "a hipótese CONFIRMADA foi testada; veredito final: REFUTADA", "refutada"},
		{"parcial por último", "não é CONFIRMADA nem REFUTADA; conclusão: PARCIAL", "parcial"},
		{"nada", "nenhum marcador aqui", ""},
	}
	for _, c := range casos {
		if got := verdictOf(c.text); got != c.want {
			t.Errorf("%s: verdictOf(%q) = %q, quer %q", c.name, c.text, got, c.want)
		}
	}
}
