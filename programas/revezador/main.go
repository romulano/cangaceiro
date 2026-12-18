package main

import (
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

const versao = "1.0"

func main() {
	arq := flag.String("proxies", "", "arquivo com um proxy por linha (# comenta)")
	addr := flag.String("addr", "127.0.0.1:8899", "porta do proxy HTTP")
	socks := flag.String("socks", "127.0.0.1:8898", "porta do SOCKS5 (vazio desliga)")
	timeout := flag.Duration("timeout", 30*time.Second, "prazo para o aperto de mão com o proxy")
	porRequest := flag.Bool("por-request", false,
		"em HTTP claro, fecha a conexão a cada request para forçar o rodízio por request")
	verboso := flag.Bool("v", false, "uma linha por saída, dizendo qual proxy da volta foi usado")
	flag.Usage = uso
	flag.Parse()

	if *arq == "" {
		fmt.Fprintln(os.Stderr, "revezador: -proxies é obrigatório")
		uso()
		os.Exit(2)
	}
	ups, err := LerArquivo(*arq)
	if err != nil {
		fmt.Fprintf(os.Stderr, "revezador: %v\n", err)
		os.Exit(1)
	}
	pool := NovaPool(ups)
	reg := &Registro{verboso: *verboso}
	s := &Servidor{pool: pool, timeout: *timeout, porRequest: *porRequest, log: reg}

	fmt.Fprintf(os.Stderr, "[revezador] %s — %d proxy(s) em rodízio\n", versao, pool.Tamanho())
	for i, u := range pool.Lista() {
		fmt.Fprintf(os.Stderr, "[revezador]   %2d. %s\n", i+1, esconderSenha(u))
	}
	fmt.Fprintf(os.Stderr, "[revezador] HTTP  em %s   →  export http_proxy=http://%s\n", *addr, *addr)
	if *socks != "" {
		fmt.Fprintf(os.Stderr, "[revezador] SOCKS em %s   →  export all_proxy=socks5://%s\n", *socks, *socks)
	}
	if *porRequest {
		fmt.Fprintln(os.Stderr, "[revezador] por-request ligado: HTTP claro sem reutilização de conexão")
	}

	srv := &http.Server{Addr: *addr, Handler: s}
	erros := make(chan error, 2)
	go func() { erros <- srv.ListenAndServe() }()

	if *socks != "" {
		ln, err := net.Listen("tcp", *socks)
		if err != nil {
			fmt.Fprintf(os.Stderr, "revezador: SOCKS em %s: %v\n", *socks, err)
			os.Exit(1)
		}
		go func() { erros <- s.ServirSocks(ln) }()
	}

	sinal := make(chan os.Signal, 1)
	signal.Notify(sinal, os.Interrupt, syscall.SIGTERM)
	select {
	case err := <-erros:
		fmt.Fprintf(os.Stderr, "revezador: %v\n", err)
		reg.Resumo(pool)
		os.Exit(1)
	case <-sinal:
		fmt.Fprintln(os.Stderr, "\n[revezador] encerrando")
		reg.Resumo(pool)
	}
}

func esconderSenha(u *Upstream) string {
	if u.URL.User == nil {
		return u.URL.String()
	}
	c := *u.URL
	if _, tem := u.URL.User.Password(); tem {
		c.User = urlUser(u.URL.User.Username())
	}
	return c.String()
}

func uso() {
	fmt.Fprintf(os.Stderr, `revezador %s — N proxies, uma volta só, para todo o arsenal

  revezador -proxies proxies.txt
  revezador -proxies proxies.txt -addr 127.0.0.1:8899 -socks 127.0.0.1:8898 -v

O arquivo tem um proxy por linha; `+"`#`"+` comenta e linha vazia é ignorada:

  http://10.0.0.1:3128
  http://usuario:senha@10.0.0.2:3128
  socks5://10.0.0.3:1080      # o de casa

Depois, aponte as ferramentas para cá:

  export http_proxy=http://127.0.0.1:8899
  export https_proxy=$http_proxy
  export all_proxy=socks5://127.0.0.1:8898

O ctfmotor faz isso sozinho com -proxies <arquivo>.

Flags:
`, versao)
	flag.PrintDefaults()
}
