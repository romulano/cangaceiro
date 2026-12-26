package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"regexp"
	"strings"
	"syscall"
)

const (
	etcHosts = "/etc/hosts"
	lockPath = "/etc/.cangaceiro-ctfhost.lock"
	marker   = "# cangaceiro:ctfhost"
)

var reHostname = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

var reservado = map[string]bool{
	"localhost": true, "localhost.localdomain": true,
	"ip6-localhost": true, "ip6-loopback": true, "broadcasthost": true,
}

func uso() {
	fmt.Fprintln(os.Stderr, `ctfHost — edita /etc/hosts sem senha (setuid root)

USO
  ctfHost add <ip> <hostname> [hostname...]
  ctfHost del <hostname-ou-ip> [...]
  ctfHost list

Só cria/remove linhas marcadas com "# cangaceiro:ctfhost". Nunca toca em linha
que não tenha essa marca, nem em hostnames reservados (localhost e afins).`)
}

func morrer(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "ctfHost: "+f+"\n", a...)
	os.Exit(1)
}

func main() {
	if len(os.Args) < 2 {
		uso()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "add":
		cmdAdd(os.Args[2:])
	case "del":
		cmdDel(os.Args[2:])
	case "list":
		cmdList()
	case "-h", "--help", "help":
		uso()
	default:
		uso()
		os.Exit(2)
	}
}

func validarIP(s string) (string, error) {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return "", fmt.Errorf("IP inválido: %q", s)
	}
	return ip.String(), nil
}

func validarHostname(s string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(s))
	if h == "" || len(h) > 253 || !reHostname.MatchString(h) {
		return "", fmt.Errorf("hostname inválido: %q", s)
	}
	if reservado[h] {
		return "", fmt.Errorf("hostname reservado, recuso tocar: %q", h)
	}
	return h, nil
}

func cmdAdd(args []string) {
	if len(args) < 2 {
		uso()
		os.Exit(2)
	}
	ip, err := validarIP(args[0])
	if err != nil {
		morrer("%v", err)
	}
	var hosts []string
	for _, a := range args[1:] {
		h, err := validarHostname(a)
		if err != nil {
			morrer("%v", err)
		}
		hosts = append(hosts, h)
	}
	if len(hosts) > 16 {
		morrer("demais hostnames numa chamada (máx. 16)")
	}

	unlock := lock()
	defer unlock()

	lines, err := lerLinhas()
	if err != nil {
		morrer("lendo %s: %v", etcHosts, err)
	}

	for _, h := range hosts {
		if achaManual(lines, h) {
			morrer("%q já tem entrada manual em %s; remova-a à mão antes", h, etcHosts)
		}
	}

	lines = removeMarcadasPorHost(lines, hosts)
	lines = append(lines, fmt.Sprintf("%s %s %s", ip, strings.Join(hosts, " "), marker))

	if err := gravar(lines); err != nil {
		morrer("gravando %s: %v", etcHosts, err)
	}
	fmt.Printf("ok: %s -> %s\n", strings.Join(hosts, ", "), ip)
}

func cmdDel(args []string) {
	if len(args) < 1 {
		uso()
		os.Exit(2)
	}
	var tokens []string
	for _, a := range args {
		tokens = append(tokens, strings.ToLower(strings.TrimSpace(a)))
	}

	unlock := lock()
	defer unlock()

	lines, err := lerLinhas()
	if err != nil {
		morrer("lendo %s: %v", etcHosts, err)
	}

	out := make([]string, 0, len(lines))
	removidas := 0
	for _, l := range lines {
		if ehMarcada(l) && linhaCasa(l, tokens) {
			removidas++
			continue
		}
		out = append(out, l)
	}
	if removidas == 0 {
		fmt.Println("nada marcado por mim para remover (entradas manuais nunca são tocadas)")
		return
	}
	if err := gravar(out); err != nil {
		morrer("gravando %s: %v", etcHosts, err)
	}
	fmt.Printf("ok: %d linha(s) removida(s)\n", removidas)
}

func cmdList() {
	lines, err := lerLinhas()
	if err != nil {
		morrer("lendo %s: %v", etcHosts, err)
	}
	var found bool
	for _, l := range lines {
		if ehMarcada(l) {
			fmt.Println(strings.TrimSpace(strings.TrimSuffix(l, marker)))
			found = true
		}
	}
	if !found {
		fmt.Println("(nenhuma entrada minha em /etc/hosts)")
	}
}

func ehMarcada(l string) bool {
	return strings.HasSuffix(strings.TrimRight(l, " \t"), marker)
}

func campos(l string) []string {
	l = strings.TrimSuffix(strings.TrimRight(l, " \t"), marker)
	return strings.Fields(l)
}

func achaManual(lines []string, host string) bool {
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") || ehMarcada(l) {
			continue
		}
		f := strings.Fields(t)
		for _, n := range f[1:] {
			if strings.ToLower(n) == host {
				return true
			}
		}
	}
	return false
}

func removeMarcadasPorHost(lines []string, hosts []string) []string {
	want := map[string]bool{}
	for _, h := range hosts {
		want[h] = true
	}
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		if ehMarcada(l) {
			f := campos(l)
			if len(f) >= 2 {
				hit := false
				for _, n := range f[1:] {
					if want[strings.ToLower(n)] {
						hit = true
						break
					}
				}
				if hit {
					continue
				}
			}
		}
		out = append(out, l)
	}
	return out
}

func linhaCasa(l string, tokens []string) bool {
	f := campos(l)
	for _, c := range f {
		lc := strings.ToLower(c)
		for _, t := range tokens {
			if lc == t {
				return true
			}
		}
	}
	return false
}

func lerLinhas() ([]string, error) {
	f, err := os.Open(etcHosts)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out, sc.Err()
}

func gravar(lines []string) error {
	tmp := etcHosts + ".alien.tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, l := range lines {
		if _, err := w.WriteString(l + "\n"); err != nil {
			f.Close()
			os.Remove(tmp)
			return err
		}
	}
	if err := w.Flush(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, 0o644); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, etcHosts)
}

func lock() func() {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		morrer("criando lock %s: %v", lockPath, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		morrer("travando %s: %v", lockPath, err)
	}
	return func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}
}
