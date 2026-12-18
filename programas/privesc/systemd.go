package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

var dirsUnidades = []string{
	"/etc/systemd/system",
	"/run/systemd/system",
	"/usr/lib/systemd/system",
	"/lib/systemd/system",
}

func (c *coletor) checarSystemd() {
	if c.self.uid == 0 {
		return
	}
	timers := timersPresentes()
	vistos := map[string]bool{}
	for _, dir := range dirsUnidades {
		ents, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if !strings.HasSuffix(e.Name(), ".service") {
				continue
			}
			caminhoUnidade := filepath.Join(dir, e.Name())
			b, err := os.ReadFile(caminhoUnidade)
			if err != nil {
				continue
			}
			u := parseUnidade(string(b))
			if !u.rodaComoRoot() {
				continue
			}
			temTimer := timers[strings.TrimSuffix(e.Name(), ".service")]
			for _, alvo := range u.alvosExec() {
				if vistos[alvo] {
					continue
				}
				sub, ok := subcasoEscalavel(alvo)
				if !ok {
					continue
				}
				vistos[alvo] = true
				sev := "high"
				disp := "o root precisa (re)iniciar a unidade para o payload rodar"
				if temTimer {
					sev = "crit"
					disp = "o .timer dispara a unidade periodicamente — a escalada é automática"
				}
				c.add(Achado{
					FType: "privesc-systemd-exec", Sev: sev,
					Title: "unidade systemd de root executa " + sub.rotulo + ": " + alvo,
					Detail: "unidade " + caminhoUnidade + " roda como root e executa " + alvo +
						" (" + sub.rotulo + "). " + disp +
						". NoNewPrivileges é irrelevante aqui: o root executa o arquivo diretamente, sem setuid.",
					Fonte: caminhoUnidade, Alvo: alvo,
					Var: sub.tipo,
				})
			}
		}
	}
}

type unidade struct {
	user    string
	dynUser bool
	execs   []string
}

func parseUnidade(txt string) unidade {
	var u unidade
	naSecaoService := false
	for _, ln := range strings.Split(txt, "\n") {
		s := strings.TrimSpace(ln)
		if strings.HasPrefix(s, "[") {
			naSecaoService = strings.EqualFold(s, "[Service]")
			continue
		}
		if !naSecaoService || s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, ";") {
			continue
		}
		k, v, ok := strings.Cut(s, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch {
		case strings.EqualFold(k, "User"):
			u.user = v
		case strings.EqualFold(k, "DynamicUser"):
			u.dynUser = ehVerdadeiro(v)
		case strings.HasPrefix(strings.ToLower(k), "execstart"):
			u.execs = append(u.execs, v)
		}
	}
	return u
}

func ehVerdadeiro(v string) bool {
	switch strings.ToLower(v) {
	case "1", "yes", "true", "on":
		return true
	}
	return false
}

func (u unidade) rodaComoRoot() bool {
	if u.dynUser {
		return false
	}
	return u.user == "" || u.user == "root" || u.user == "0"
}

func (u unidade) alvosExec() []string {
	var out []string
	visto := map[string]bool{}
	add := func(p string) {
		if strings.HasPrefix(p, "/") && !visto[p] {
			visto[p] = true
			out = append(out, p)
		}
	}
	for _, linha := range u.execs {
		campos := strings.Fields(linha)
		if len(campos) == 0 {
			continue
		}
		exe := strings.TrimLeft(campos[0], "-@+!:")
		add(exe)
		for _, arg := range campos[1:] {
			add(arg)
		}
	}
	return out
}

type subcaso struct {
	tipo   string
	rotulo string
}

func subcasoEscalavel(alvo string) (subcaso, bool) {
	if strings.HasPrefix(alvo, "/dev/") || strings.HasPrefix(alvo, "/proc/") || strings.HasPrefix(alvo, "/sys/") {
		return subcaso{}, false
	}
	if donoSymlink(alvo) {
		return subcaso{tipo: "symlink", rotulo: "symlink que eu possuo"}, true
	}
	info, err := os.Stat(alvo)
	if err == nil && info.Mode().IsRegular() && podeEscrever(alvo) {
		return subcaso{tipo: "gravavel", rotulo: "arquivo gravável"}, true
	}
	if os.IsNotExist(err) && souDono(filepath.Dir(alvo)) {
		return subcaso{tipo: "gravavel", rotulo: "arquivo criável (diretório meu)"}, true
	}
	return subcaso{}, false
}

func donoSymlink(p string) bool {
	li, err := os.Lstat(p)
	if err != nil || li.Mode()&os.ModeSymlink == 0 {
		return false
	}
	st, ok := li.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}

func timersPresentes() map[string]bool {
	out := map[string]bool{}
	for _, dir := range dirsUnidades {
		ents, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), ".timer") {
				out[strings.TrimSuffix(e.Name(), ".timer")] = true
			}
		}
	}
	return out
}
