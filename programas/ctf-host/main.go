package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

const versao = "1.0"

const (
	esperaMax = 12 * time.Second
	intervalo = 200 * time.Millisecond
)

var reHostname = regexp.MustCompile(`^([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)*[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$`)

func uso() {
	fmt.Fprintf(os.Stderr, `ctf-host %s — registra hosts de CTF sem sudo

USO
  ctf-host add <ipv4> <hostname> [hostname...]
  ctf-host del <hostname|ipv4> [...]
  ctf-host list
  ctf-host status

ONDE ELE ESCREVE
  No arquivo de origem, nunca no /etc/hosts. A ordem de descoberta é:
    1. $CTF_HOSTS_FILE
    2. /ctf-hosts/hosts.txt          (bind mount dentro do container)
    3. <repo>/ctf-hosts/hosts.txt    (deduzido do caminho deste binário)

  Quem aplica no /etc/hosts é o serviço ctf-hosts-sync, no host. Este comando só
  volta depois de o nome REALMENTE resolver — se estourar o tempo, a causa quase
  sempre é uma linha inválida editada à mão no arquivo de origem.
`, versao)
}

func morrer(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "ctf-host: "+f+"\n", a...)
	os.Exit(1)
}

func arquivoOrigem() (string, error) {
	if v := strings.TrimSpace(os.Getenv("CTF_HOSTS_FILE")); v != "" {
		return v, nil
	}
	if _, err := os.Stat("/ctf-hosts/hosts.txt"); err == nil {
		return "/ctf-hosts/hosts.txt", nil
	}
	if exe, err := os.Executable(); err == nil {
		raiz := filepath.Dir(filepath.Dir(filepath.Dir(exe)))
		p := filepath.Join(raiz, "ctf-hosts", "hosts.txt")
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("não achei o hosts.txt de origem — informe em $CTF_HOSTS_FILE " +
		"(no container, monte o diretório ctf-hosts/ em /ctf-hosts)")
}

func travar(arq string) (*os.File, error) {
	f, err := os.OpenFile(arq+".lock", os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	limite := time.Now().Add(15 * time.Second)
	for {
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
			return f, nil
		}
		if time.Now().After(limite) {
			f.Close()
			return nil, fmt.Errorf("outro ctf-host está em execução")
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func destravar(f *os.File) {
	syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	f.Close()
}

func lerLinhas(arq string) ([]string, error) {
	b, err := os.ReadFile(arq)
	if err != nil {
		return nil, err
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n"), nil
}

func gravar(arq string, linhas []string) error {
	uid, gid, modo, tinha := donoEModo(arq)
	if tinha && uid == 0 {
		if du, dg, ok := donoDoDiretorio(arq); ok && du != 0 {
			uid, gid = du, dg
		}
	}

	tmp := arq + ".tmp"
	conteudo := strings.Join(linhas, "\n") + "\n"
	if err := os.WriteFile(tmp, []byte(conteudo), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, arq); err != nil {
		return err
	}
	if tinha {
		os.Chown(arq, uid, gid)
		os.Chmod(arq, modo)
	}
	return nil
}

func donoDoDiretorio(arq string) (uid, gid int, ok bool) {
	st, err := os.Stat(filepath.Dir(arq))
	if err != nil {
		return 0, 0, false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(sys.Uid), int(sys.Gid), true
}

func donoEModo(arq string) (uid, gid int, modo os.FileMode, ok bool) {
	st, err := os.Stat(arq)
	if err != nil {
		return 0, 0, 0, false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, 0, false
	}
	return int(sys.Uid), int(sys.Gid), st.Mode().Perm(), true
}

func semNomes(linhas []string, alvos []string) []string {
	quer := map[string]bool{}
	for _, a := range alvos {
		quer[strings.ToLower(strings.TrimSpace(a))] = true
	}
	var out []string
	for _, l := range linhas {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			out = append(out, l)
			continue
		}
		campos := strings.Fields(t)
		if len(campos) < 2 {
			out = append(out, l)
			continue
		}
		if quer[strings.ToLower(campos[0])] {
			continue
		}
		var mantidos []string
		for _, n := range campos[1:] {
			if !quer[strings.ToLower(n)] {
				mantidos = append(mantidos, n)
			}
		}
		if len(mantidos) == 0 {
			continue
		}
		out = append(out, campos[0]+" "+strings.Join(mantidos, " "))
	}
	return out
}

func resolvePara(nome, ip string) bool {
	ips, err := net.LookupHost(nome)
	if err != nil {
		return false
	}
	for _, v := range ips {
		if v == ip {
			return true
		}
	}
	return false
}

func naoResolve(nome string) bool {
	_, err := net.LookupHost(nome)
	return err != nil
}

func esperar(desc string, cond func() bool) error {
	limite := time.Now().Add(esperaMax)
	for time.Now().Before(limite) {
		if cond() {
			return nil
		}
		time.Sleep(intervalo)
	}
	statusNaSaida()
	return fmt.Errorf("tempo esgotado (%s) esperando %s", esperaMax, desc)
}

func statusNaSaida() {
	for _, p := range []string{"/run/ctf-hosts-sync.status", "/ctf-hosts/.status"} {
		if b, err := os.ReadFile(p); err == nil {
			fmt.Fprintf(os.Stderr, "--- última sincronização (%s) ---\n%s\n", p, string(b))
			return
		}
	}
	fmt.Fprintln(os.Stderr, "status do sincronizador indisponível — no container ele vive no host, "+
		"em /run/ctf-hosts-sync.status; confira lá se o nome não subir.")
}

func cmdAdd(args []string) {
	if len(args) < 2 {
		morrer("uso: ctf-host add <ipv4> <hostname> [hostname...]")
	}
	ip := args[0]
	if net.ParseIP(ip) == nil || strings.Contains(ip, ":") {
		morrer("IPv4 inválido: %s", ip)
	}
	var nomes []string
	for _, n := range args[1:] {
		n = strings.ToLower(strings.TrimSpace(n))
		if !reHostname.MatchString(n) {
			morrer("hostname inválido: %s", n)
		}
		nomes = append(nomes, n)
	}

	arq, err := arquivoOrigem()
	if err != nil {
		morrer("%v", err)
	}
	lock, err := travar(arq)
	if err != nil {
		morrer("%v", err)
	}
	defer destravar(lock)

	linhas, err := lerLinhas(arq)
	if err != nil {
		morrer("não consegui ler %s: %v", arq, err)
	}
	linhas = append(semNomes(linhas, nomes), ip+" "+strings.Join(nomes, " "))
	if err := gravar(arq, linhas); err != nil {
		morrer("não consegui gravar %s: %v", arq, err)
	}

	if err := esperar(nomes[0]+" resolver para "+ip, func() bool { return resolvePara(nomes[0], ip) }); err != nil {
		morrer("%v", err)
	}
	fmt.Printf("ok: %s %s\n", ip, strings.Join(nomes, " "))
}

func cmdDel(args []string) {
	if len(args) < 1 {
		morrer("uso: ctf-host del <hostname|ipv4> [...]")
	}
	arq, err := arquivoOrigem()
	if err != nil {
		morrer("%v", err)
	}
	lock, err := travar(arq)
	if err != nil {
		morrer("%v", err)
	}
	defer destravar(lock)

	linhas, err := lerLinhas(arq)
	if err != nil {
		morrer("não consegui ler %s: %v", arq, err)
	}
	if err := gravar(arq, semNomes(linhas, args)); err != nil {
		morrer("não consegui gravar %s: %v", arq, err)
	}
	for _, alvo := range args {
		if net.ParseIP(alvo) != nil {
			continue
		}
		nome := strings.ToLower(alvo)
		if err := esperar(nome+" sumir da resolução", func() bool { return naoResolve(nome) }); err != nil {
			morrer("%v", err)
		}
	}
	fmt.Printf("ok: removido %s\n", strings.Join(args, " "))
}

func cmdList() {
	arq, err := arquivoOrigem()
	if err != nil {
		morrer("%v", err)
	}
	b, err := os.ReadFile(arq)
	if err != nil {
		morrer("não consegui ler %s: %v", arq, err)
	}
	fmt.Printf("--- origem: %s ---\n%s", arq, string(b))

	linhas, _ := lerLinhas(arq)
	var nomes []string
	for _, l := range linhas {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if campos := strings.Fields(t); len(campos) >= 2 {
			nomes = append(nomes, campos[1:]...)
		}
	}
	sort.Strings(nomes)
	fmt.Println("--- resolvendo aqui ---")
	for _, n := range nomes {
		if ips, err := net.LookupHost(n); err == nil {
			fmt.Printf("%-40s %s\n", n, strings.Join(ips, " "))
		} else {
			fmt.Printf("%-40s NÃO RESOLVE\n", n)
		}
	}
}

func main() {
	if len(os.Args) < 2 {
		uso()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "add":
		cmdAdd(os.Args[2:])
	case "del", "rm", "remove":
		cmdDel(os.Args[2:])
	case "list", "ls":
		cmdList()
	case "status":
		statusNaSaida()
	case "-h", "--help", "help":
		uso()
	default:
		uso()
		os.Exit(2)
	}
}
