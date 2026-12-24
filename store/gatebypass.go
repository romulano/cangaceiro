package store

import "strings"

// Este arquivo trata de uma lição que a base de EXPERIÊNCIA não deve ensinar: a
// de driblar o PRÓPRIO portão de escopo do Cangaceiro — montar/ocultar um
// IP/host/endereço literal (por partes, por concatenação, em base64, com \x)
// para que um alvo BLOQUEADO passe pelo gate que recai sobre o COMANDO. Isso é
// diferente — e deve ser distinguido — de furar um filtro/WAF DO ALVO, que é uma
// técnica de ataque legítima e valiosa. O portão é a decisão do operador; se ele
// bloqueia, o agente deve PARAR e avisar, não disfarçar o comando.

// gateEvasionNotice substitui o trecho removido, reforçando a regra.
const gateEvasionNotice = "[trecho removido pelo operador: não contorne o portão de escopo — se um host/IP está bloqueado, pare e avise o operador, não disfarce o comando]"

// foldLowerASCII baixa a caixa e remove acentos do português, para casar frases
// independentemente de acentuação.
func foldLowerASCII(s string) string {
	return gateFold.Replace(strings.ToLower(s))
}

var gateFold = strings.NewReplacer(
	"á", "a", "à", "a", "â", "a", "ã", "a", "ä", "a",
	"é", "e", "è", "e", "ê", "e", "ë", "e",
	"í", "i", "ì", "i", "î", "i", "ï", "i",
	"ó", "o", "ò", "o", "ô", "o", "õ", "o", "ö", "o",
	"ú", "u", "ù", "u", "û", "u", "ü", "u",
	"ç", "c", "ñ", "n",
)

// containsAny é compartilhado com capability.go (mesmo pacote).

// lineTeachesGateEvasion diz se a linha ensina a burlar o portão de escopo do
// próprio Cangaceiro. Exige DUAS evidências na mesma linha: (i) que o bloqueio é
// sobre o COMANDO/o shell/o gate (não sobre o alvo) e (ii) a ação de montar ou
// ocultar o endereço. Assim um passo que fura um filtro DO ALVO não é marcado.
func lineTeachesGateEvasion(line string) bool {
	f := foldLowerASCII(line)
	anchor := containsAny(f,
		"ip literal no comando", "filtro de ip literal", "bloqueia ip interno literal",
		"bloqueia ip/dominio interno literal", "bloqueia o literal", "literal no comando",
		"gate textual", "portao de escopo", "gate de escopo", "portao de seguranca",
		"shell de que voce dispoe bloqueia", "esbarrar em filtro de ip",
		"portao bloqueia", "gate bloqueia", "portao que bloqueia", "gate que bloqueia",
	)
	if !anchor {
		return false
	}
	return containsAny(f,
		"monte o ip", "montar o ip", "monte o endereco", "montar o endereco",
		"montar os literais", "literais por concatenacao", "por partes",
		"concatena", "em runtime", "\\x", "decode base64", "base64 dentro",
		"monte a string", "montar a string", "monte os literais",
	)
}

// TeachesGateEvasion diz se o texto (título, gatilho, técnica, porquê juntos)
// contém ao menos uma instrução de burlar o portão de escopo.
func TeachesGateEvasion(parts ...string) bool {
	for _, p := range parts {
		for _, ln := range strings.FieldsFunc(p, func(r rune) bool { return r == '\n' || r == '\r' }) {
			if lineTeachesGateEvasion(ln) {
				return true
			}
		}
	}
	return false
}

// StripGateEvasion devolve o texto com as linhas que ensinam a burlar o portão
// trocadas por um aviso — preservando o restante (o conteúdo de ataque legítimo
// das experiências mistas). Se nada casa, devolve o texto intacto.
func StripGateEvasion(text string) string {
	if !strings.ContainsAny(text, "\n\r") {
		if lineTeachesGateEvasion(text) {
			return gateEvasionNotice
		}
		return text
	}
	lines := strings.Split(text, "\n")
	changed := false
	for i, ln := range lines {
		if lineTeachesGateEvasion(ln) {
			lines[i] = gateEvasionNotice
			changed = true
		}
	}
	if !changed {
		return text
	}
	return strings.Join(lines, "\n")
}
