// Package safeenv devolve a parte SEGURA do ambiente do Cangaceiro para passar
// a subprocessos do agente (shell, programas do arsenal, sessões interativas).
//
// O processo do Cangaceiro carrega segredos no ambiente — o token do painel, o
// da Gaiola, o do arauto, chaves de API. Herdar os.Environ() inteiro num
// comando montado a partir de uma hipótese vaza esses segredos para algo que o
// alvo pode influenciar. Aqui filtramos por uma allowlist: só o que um comando
// legítimo precisa (PATH, HOME, locale) passa; o resto fica para trás.
package safeenv

import (
	"os"
	"strings"
)

// allow são as variáveis que um subprocesso pode herdar. Qualquer coisa fora
// desta lista (tokens, chaves) não é repassada.
var allow = map[string]bool{
	"PATH": true, "HOME": true, "USER": true, "LOGNAME": true, "SHELL": true,
	"LANG": true, "LANGUAGE": true, "TERM": true, "TZ": true,
	"TMPDIR": true, "PWD": true, "HOSTNAME": true,
	"XDG_RUNTIME_DIR": true, "XDG_CACHE_HOME": true, "XDG_DATA_HOME": true,
}

// allowPrefix libera famílias inteiras (ex.: todas as LC_*).
var allowPrefix = []string{"LC_"}

// Base devolve só a fatia permitida do ambiente atual.
func Base() []string {
	out := make([]string, 0, len(allow))
	for _, kv := range os.Environ() {
		i := strings.IndexByte(kv, '=')
		if i < 0 {
			continue
		}
		if k := kv[:i]; allow[k] || hasAllowedPrefix(k) {
			out = append(out, kv)
		}
	}
	return out
}

// With devolve a base segura seguida das variáveis extras (ex.: as do proxy de
// gravação). As extras vêm depois, então sobrepõem a base em caso de repetição.
func With(extra []string) []string {
	return append(Base(), extra...)
}

func hasAllowedPrefix(k string) bool {
	for _, p := range allowPrefix {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}
