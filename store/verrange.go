package store

import (
	"regexp"
	"strconv"
	"strings"
)

// verParts é uma versão normalizada em 4 componentes numéricos (maior.menor.patch.extra).
type verParts [4]int

func cmpVer(a, b verParts) int {
	for i := range a {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// parseVer lê "v13.48.0", "13.48", "8.2.1-beta" e devolve as partes numéricas e
// quantas foram informadas (n=0 → não é versão). Sufixos de pré-release são ignorados.
func parseVer(s string) (verParts, int) {
	var v verParts
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimPrefix(s, "v")
	if i := strings.IndexAny(s, "-+ "); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return v, 0
	}
	n := 0
	for _, p := range strings.Split(s, ".") {
		if n == len(v) {
			break
		}
		if p == "x" || p == "*" {
			break
		}
		num, err := strconv.Atoi(p)
		if err != nil || num < 0 {
			return v, 0
		}
		v[n] = num
		n++
	}
	return v, n
}

// prefixUpper devolve a menor versão que já está FORA do prefixo informado:
// "13" → 14.0.0.0; "13.48" → 13.49.0.0.
func prefixUpper(v verParts, n int) verParts {
	if n <= 0 {
		return v
	}
	var u verParts
	copy(u[:n], v[:n])
	u[n-1]++
	return u
}

type verBound struct {
	set bool
	v   verParts
	inc bool
}

// verInterval é um intervalo de versões; sem limite = aberto daquele lado.
type verInterval struct {
	lo, hi verBound
}

func (iv *verInterval) lower(v verParts, inc bool) {
	if !iv.lo.set || cmpVer(v, iv.lo.v) > 0 || (cmpVer(v, iv.lo.v) == 0 && !inc) {
		iv.lo = verBound{true, v, inc}
	}
}

func (iv *verInterval) upper(v verParts, inc bool) {
	if !iv.hi.set || cmpVer(v, iv.hi.v) < 0 || (cmpVer(v, iv.hi.v) == 0 && !inc) {
		iv.hi = verBound{true, v, inc}
	}
}

func (iv verInterval) empty() bool {
	if !iv.lo.set || !iv.hi.set {
		return false
	}
	c := cmpVer(iv.lo.v, iv.hi.v)
	return c > 0 || (c == 0 && !(iv.lo.inc && iv.hi.inc))
}

func (iv verInterval) intersects(o verInterval) bool {
	x := iv
	if o.lo.set {
		x.lower(o.lo.v, o.lo.inc)
	}
	if o.hi.set {
		x.upper(o.hi.v, o.hi.inc)
	}
	return !x.empty()
}

var (
	reOpSpace = regexp.MustCompile(`(>=|<=|==|!=|>|<|=|\^|~)\s+`)
	reHyphen  = regexp.MustCompile(`(\S+)\s+-\s+(\S+)`)
)

// parseRange converte uma restrição em uma lista de intervalos (OR entre eles).
// Aceita: "*", "13.48.0", "13", "13.x", ">=13.40 <13.49", ">=13.40,<13.49",
// "^13.4", "~8.2", "13.0 - 13.48", e "||" para alternativas. ok=false se nada fizer sentido.
func parseRange(expr string) ([]verInterval, bool) {
	expr = strings.TrimSpace(expr)
	if expr == "" || expr == "*" || strings.EqualFold(expr, "x") || strings.EqualFold(expr, "qualquer") || strings.EqualFold(expr, "any") {
		return []verInterval{{}}, true
	}
	var out []verInterval
	for _, alt := range strings.Split(expr, "||") {
		alt = reHyphen.ReplaceAllString(strings.TrimSpace(alt), ">=$1 <=$2")
		alt = reOpSpace.ReplaceAllString(alt, "$1")
		alt = strings.ReplaceAll(alt, ",", " ")
		var iv verInterval
		terms := 0
		for _, t := range strings.Fields(alt) {
			op := ""
			for _, cand := range []string{">=", "<=", "==", "!=", ">", "<", "=", "^", "~"} {
				if strings.HasPrefix(t, cand) {
					op = cand
					break
				}
			}
			v, n := parseVer(strings.TrimPrefix(t, op))
			if n == 0 {
				if t == "*" {
					terms++
				}
				continue
			}
			terms++
			switch op {
			case ">=":
				iv.lower(v, true)
			case ">":
				// ">13" = acima de toda a série 13.x
				if n < 4 {
					iv.lower(prefixUpper(v, n), true)
				} else {
					iv.lower(v, false)
				}
			case "<=":
				if n < 4 {
					iv.upper(prefixUpper(v, n), false)
				} else {
					iv.upper(v, true)
				}
			case "<":
				iv.upper(v, false)
			case "^":
				iv.lower(v, true)
				switch {
				case v[0] > 0 || n == 1:
					iv.upper(prefixUpper(v, 1), false)
				case v[1] > 0 || n == 2:
					iv.upper(prefixUpper(v, 2), false)
				default:
					iv.upper(prefixUpper(v, 3), false)
				}
			case "~":
				iv.lower(v, true)
				if n >= 2 {
					iv.upper(prefixUpper(v, 2), false)
				} else {
					iv.upper(prefixUpper(v, 1), false)
				}
			case "!=":
				// exclusão pontual não estreita o intervalo (conservador: continua casando).
			default: // "=", "==" ou sem operador: exato se completo, prefixo se parcial
				if n >= 3 {
					iv.lower(v, true)
					iv.upper(v, true)
				} else {
					iv.lower(v, true)
					iv.upper(prefixUpper(v, n), false)
				}
			}
		}
		if terms > 0 {
			out = append(out, iv)
		}
	}
	return out, len(out) > 0
}

// versionInterval transforma uma versão DETECTADA em intervalo: completa vira ponto,
// parcial ("13", "13.48") vira a série inteira — assim "laravel 13" casa com ">=13.40 <13.49".
func versionInterval(ver string) (verInterval, bool) {
	v, n := parseVer(ver)
	if n == 0 {
		return verInterval{}, false
	}
	var iv verInterval
	iv.lower(v, true)
	if n >= 3 {
		iv.upper(v, true)
	} else {
		iv.upper(prefixUpper(v, n), false)
	}
	return iv, true
}

// VersionMatches diz se a versão detectada pode estar dentro da restrição do item.
// Restrição vazia/ilegível ou versão vazia/ilegível = casa (não descarta por falta de dado).
func VersionMatches(constraint, version string) bool {
	if strings.TrimSpace(version) == "" || strings.TrimSpace(constraint) == "" {
		return true
	}
	ivs, ok := parseRange(constraint)
	if !ok {
		return true
	}
	vi, ok := versionInterval(version)
	if !ok {
		return true
	}
	for _, iv := range ivs {
		if iv.intersects(vi) {
			return true
		}
	}
	return false
}
