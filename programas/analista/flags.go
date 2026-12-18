package main

import (
	"context"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

var reFlag = regexp.MustCompile(`(^|[\s,|(\[])(--?[A-Za-z][A-Za-z0-9-]*)`)

var reCabecalhoUso = regexp.MustCompile(`(?i)^\s*(USO|USAGE|MODO DE USO)\s*:?\s*$`)

type ajudaFerramenta struct {
	uso   []string
	flags map[string]bool
	lida  bool
}

var (
	ajudaMu    sync.Mutex
	ajudaCache = map[string]ajudaFerramenta{}
)

func ajudaDe(programas, ferramenta string) ajudaFerramenta {
	chave := programas + "\x00" + ferramenta
	ajudaMu.Lock()
	if a, ok := ajudaCache[chave]; ok {
		ajudaMu.Unlock()
		return a
	}
	ajudaMu.Unlock()

	a := lerAjuda(programas, ferramenta)
	ajudaMu.Lock()
	ajudaCache[chave] = a
	ajudaMu.Unlock()
	return a
}

func lerAjuda(programas, ferramenta string) ajudaFerramenta {
	bin := filepath.Join(programas, ferramenta, ferramenta)
	if _, err := exec.LookPath(bin); err != nil {
		p, err2 := exec.LookPath(ferramenta)
		if err2 != nil {
			return ajudaFerramenta{}
		}
		bin = p
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-h")
	cmd.Stdin = nil
	saida, _ := cmd.CombinedOutput()
	texto := string(saida)
	if strings.TrimSpace(texto) == "" {
		return ajudaFerramenta{}
	}

	a := ajudaFerramenta{flags: map[string]bool{}, lida: true}
	for _, m := range reFlag.FindAllStringSubmatch(texto, -1) {
		a.flags[m[2]] = true
	}
	a.uso = secaoDeUso(texto, ferramenta)
	return a
}

func secaoDeUso(texto, ferramenta string) []string {
	linhas := strings.Split(texto, "\n")
	var out []string
	dentro := false
	for _, l := range linhas {
		if reCabecalhoUso.MatchString(l) {
			dentro = true
			continue
		}
		if !dentro {
			continue
		}
		t := strings.TrimSpace(l)
		if t == "" {
			if len(out) > 0 {
				break
			}
			continue
		}
		if l == strings.ToUpper(l) && !strings.HasPrefix(t, "-") && !strings.Contains(t, ferramenta) {
			break
		}
		out = append(out, t)
		if len(out) >= 3 {
			break
		}
	}
	if len(out) == 0 {
		for _, l := range linhas {
			if t := strings.TrimSpace(l); strings.HasPrefix(t, ferramenta+" ") {
				out = append(out, t)
				break
			}
		}
	}
	return out
}

func (t *Trilhos) UsoDe(ferramenta string) string {
	a := ajudaDe(t.programas, ferramenta)
	if len(a.uso) == 0 {
		return ""
	}
	return a.uso[0]
}

func nomeDaFlag(arg string) []string {
	nome := arg
	if i := strings.IndexByte(nome, '='); i > 0 {
		nome = nome[:i]
	}
	formas := []string{nome}
	cortado := strings.TrimRight(nome, "0123456789")
	if cortado != nome && len(cortado) > 1 {
		formas = append(formas, cortado)
	}
	return formas
}

func ehFlag(arg string) bool {
	if len(arg) < 2 || arg[0] != '-' {
		return false
	}
	if arg == "-" || arg == "--" {
		return false
	}
	c := arg[1]
	return !(c >= '0' && c <= '9')
}

func (t *Trilhos) FlagDesconhecida(ferramenta string, args []string) (flag, uso string) {
	a := ajudaDe(t.programas, ferramenta)
	if !a.lida || len(a.flags) == 0 {
		return "", ""
	}
	for _, arg := range args {
		if !ehFlag(arg) {
			continue
		}
		achou := false
		for _, forma := range nomeDaFlag(arg) {
			if a.flags[forma] {
				achou = true
				break
			}
		}
		if !achou {
			u := ""
			if len(a.uso) > 0 {
				u = a.uso[0]
			}
			return arg, u
		}
	}
	return "", ""
}
