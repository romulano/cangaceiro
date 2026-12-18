package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

var argsDestrutivos = []string{
	"rm ", "rm -", "mkfs", "dd if=", "dd of=", ">/dev/", "shutdown", "reboot",
	"halt", "poweroff", ":(){", "chmod 777 /", "chown -R", "iptables -F",
	"DROP TABLE", "DROP DATABASE", "TRUNCATE ", "DELETE FROM", "UPDATE ",
	"flushall", "FLUSHALL", "--delete", "curl | sh", "| sh", "| bash",
}

var flagsDeTaxa = map[string]bool{"-rate": true, "-t": true, "-c": true, "-threads": true}

var ferramentasProibidas = map[string]string{
	"sshcred":     "a porta 22 tem trilho próprio no motor; a IA não decide tocá-la",
	"privesc":     "escalada de privilégio é decisão do operador (-escalar)",
	"revlistener": "shell reversa é decisão do operador (-listen)",
	"tcprelay":    "encaminhamento de porta muda a topologia da corrida",
	"botpwn":      "efeito fora do alvo",
	"h1pick":      "não toca alvo nenhum; não é passo de teste",
	"ctfmotor":    "o motor não se chama de dentro de si",
}

type Trilhos struct {
	permitidas map[string]bool
	taxaMax    int
	escopo     []string
	programas  string
}

func NovosTrilhos(cfg *Config, programas string, escopo []string) *Trilhos {
	t := &Trilhos{
		permitidas: map[string]bool{},
		taxaMax:    cfg.Politica.TaxaMaxima,
		escopo:     append(append([]string{}, cfg.Politica.Escopo...), escopo...),
		programas:  programas,
	}
	if t.taxaMax <= 0 {
		t.taxaMax = 20
	}
	lista := cfg.Politica.FerramentasPermitidas
	if len(lista) == 0 {
		lista = descobrirFerramentas(programas)
	}
	for _, f := range lista {
		if _, proibida := ferramentasProibidas[f]; !proibida {
			t.permitidas[f] = true
		}
	}
	return t
}

func descobrirFerramentas(programas string) []string {
	entradas, err := os.ReadDir(programas)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entradas {
		if !e.IsDir() {
			continue
		}
		nome := e.Name()
		bin := filepath.Join(programas, nome, nome)
		if st, err := os.Stat(bin); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			out = append(out, nome)
		}
	}
	sort.Strings(out)
	return out
}

func (t *Trilhos) Ferramentas() []string {
	out := make([]string, 0, len(t.permitidas))
	for f := range t.permitidas {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

func (t *Trilhos) Conferir(ferramenta string, args []string) (corrigidos []string, motivo string) {
	if ferramenta == "" {
		return nil, "proposta sem ferramenta"
	}
	if por, proibida := ferramentasProibidas[ferramenta]; proibida {
		return nil, fmt.Sprintf("ferramenta %q recusada: %s", ferramenta, por)
	}
	if !t.permitidas[ferramenta] {
		return nil, fmt.Sprintf("ferramenta %q não está compilada em programas/ (ou não está na lista branca)", ferramenta)
	}
	linha := ferramenta + " " + strings.Join(args, " ")
	for _, p := range argsDestrutivos {
		if strings.Contains(linha, p) {
			return nil, fmt.Sprintf("comando recusado: contém %q — a IA não propõe operação destrutiva", strings.TrimSpace(p))
		}
	}
	for _, x := range args {
		if (strings.HasPrefix(x, "ia:") || strings.HasPrefix(x, "seclists:")) && !refListaValida(x) {
			return nil, fmt.Sprintf("referência de lista %q inválida: use ia:<nome> ou seclists:<caminho relativo, sem ..>", x)
		}
	}
	corrigidos = append([]string{}, args...)
	for i := 0; i < len(corrigidos); i++ {
		if !flagsDeTaxa[corrigidos[i]] || i+1 >= len(corrigidos) {
			continue
		}
		n, err := strconv.Atoi(corrigidos[i+1])
		if err != nil || n <= t.taxaMax {
			continue
		}
		corrigidos[i+1] = strconv.Itoa(t.taxaMax)
	}
	if alvo, fora := t.foraDoEscopo(corrigidos); fora {
		return nil, fmt.Sprintf("alvo %q fora do escopo desta corrida", alvo)
	}
	if flag, uso := t.FlagDesconhecida(ferramenta, corrigidos); flag != "" {
		m := fmt.Sprintf("%s não aceita a opção %s", ferramenta, flag)
		if uso != "" {
			m += " — o uso é: " + uso
		}
		return nil, m
	}
	return corrigidos, ""
}

func (t *Trilhos) foraDoEscopo(args []string) (string, bool) {
	if len(t.escopo) == 0 {
		return "", false
	}
	for _, a := range args {
		h := hostDeArgumento(a)
		if h == "" {
			continue
		}
		if !t.noEscopo(h) {
			return h, true
		}
	}
	return "", false
}

func (t *Trilhos) noEscopo(host string) bool {
	for _, e := range t.escopo {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if strings.EqualFold(e, host) {
			return true
		}
		if strings.Contains(e, "/") {
			if _, rede, err := net.ParseCIDR(e); err == nil {
				if ip := net.ParseIP(host); ip != nil && rede.Contains(ip) {
					return true
				}
			}
		}
		if strings.HasPrefix(e, ".") && strings.HasSuffix(strings.ToLower(host), strings.ToLower(e)) {
			return true
		}
	}
	return false
}

func hostDeArgumento(a string) string {
	if strings.HasPrefix(a, "-") {
		return ""
	}
	if i := strings.Index(a, "://"); i >= 0 {
		resto := a[i+3:]
		if j := strings.IndexAny(resto, "/?#"); j >= 0 {
			resto = resto[:j]
		}
		if h, _, err := net.SplitHostPort(resto); err == nil {
			return h
		}
		return resto
	}
	if net.ParseIP(a) != nil {
		return a
	}
	if strings.Count(a, ".") >= 1 && !strings.ContainsAny(a, " /\\=") && !ehNumero(a) {
		return a
	}
	return ""
}

func ehNumero(s string) bool {
	_, err := strconv.ParseFloat(s, 64)
	return err == nil
}
