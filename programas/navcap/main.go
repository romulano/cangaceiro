package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const version = "1.0"

func usage() {
	fmt.Fprintf(os.Stderr, `navcap %s — captura páginas renderizadas usando o seu navegador (extensão + bridge)

Abre a URL no Chrome de verdade (com os seus cookies e sessões), espera o
JavaScript montar a tela e grava em disco o que o HTTP puro não alcança:

  <out>/<alvo>/dom.html       DOM renderizado, depois do JS
  <out>/<alvo>/texto.txt      o texto visível da página
  <out>/<alvo>/rede.json      toda requisição que a página fez
  <out>/<alvo>/corpos/*       corpo das respostas (bundles, JSON da API interna)
  <out>/<alvo>/console.txt    o que a aplicação logou no console

Esse diretório é exatamente o que o motor lê:

  ctfmotor -U http://alvo.lab -ctf 01 -loot-in ctf-01/loot/browser

USO
  navcap -u http://alvo.lab [-u http://alvo.lab/painel ...] [-out <dir>]

OPÇÕES
  -u, --url <url>     URL a capturar (repetível; também aceita posicional)
  -out <dir>          onde gravar                              (padrão: loot/browser)
  -json               emite NDJSON (contrato de ../EVENTOS.md)
  -porta <n>          porta do hub do bridge          (padrão: $BRIDGE_PORT ou 8777)
  -token <t>          token do bridge     (padrão: $BRIDGE_TOKEN ou ~/.llm-browser-bridge/token)
  -hub <caminho>      hub.js a subir se ninguém tiver subido      (padrão: $BRIDGE_HUB)
  -espera <dur>       pausa fixa após o load                              (padrão: 1.2s)
  -ocioso <dur>       rede parada por este tempo = página pronta           (padrão: 800ms)
  -teto-idle <dur>    teto da espera por rede ociosa                        (padrão: 15s)
  -timeout <dur>      teto por comando na extensão                          (padrão: 60s)
  -corpos <n>         máx. de corpos de resposta salvos por página          (padrão: 40)
  -externos           salvar também recursos de outros hosts (CDN)      (padrão: não)
  -rolar              rolar até o fim antes de ler (dispara lazy-load)
  -cookies            salvar os cookies do alvo em cookies.json
  -no-console         não salvar o console da página
  -aba <tabId>        usar uma aba já aberta em vez de abrir uma nova
  -manter             não fechar a aba ao terminar (para inspecionar na mão)
  -escopo <cidr>      amplia o escopo autorizado (repetível)   (padrão: 172.16.0.0/12)
  -allow-localhost    permite alvo em 127.0.0.0/8
  -h, --help          esta ajuda

PRÉ-REQUISITOS
  O Chrome precisa estar aberto com a extensão "LLM Browser Bridge" carregada e
  o badge em "on". O hub sobe sozinho quando algum cliente MCP está rodando; sem
  nenhum, o navcap tenta subi-lo (precisa de node e do caminho em -hub/$BRIDGE_HUB).

SAÍDA
  texto por padrão. Com -json: um evento http por página, um loot por arquivo
  gravado e um finding ftype=nav-captura apontando o diretório — que é o que
  faz o motor reingerir a captura sozinho.
`, version)
}

func die(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "navcap: "+f+"\n", a...)
	os.Exit(2)
}

func main() {
	o := Opcoes{
		Out: "loot/browser", Espera: 1200 * time.Millisecond, Ocioso: 800 * time.Millisecond,
		TetoIdle: 15 * time.Second, Timeout: 60 * time.Second, Corpos: 40, Console: true,
	}
	var (
		alvos      []string
		escopos    []string
		porta      = os.Getenv("BRIDGE_PORT")
		token      string
		hubPath    = os.Getenv("BRIDGE_HUB")
		localhostK bool
	)
	if porta == "" {
		porta = "8777"
	}
	if hubPath == "" {
		hubPath = hubPadrao
	}

	argv := os.Args[1:]
	prox := func(i *int, nome string) string {
		if *i+1 >= len(argv) {
			die("a opção %s exige um valor", nome)
		}
		*i++
		return argv[*i]
	}
	dur := func(nome, v string) time.Duration {
		d, err := time.ParseDuration(v)
		if err != nil {
			die("%s inválido: %v", nome, err)
		}
		return d
	}

	for i := 0; i < len(argv); i++ {
		switch a := argv[i]; a {
		case "-h", "--help":
			usage()
			return
		case "-u", "--url":
			alvos = append(alvos, prox(&i, a))
		case "-out", "-o":
			o.Out = prox(&i, a)
		case "-json", "--json":
			jsonOut = true
		case "-porta", "-p":
			porta = prox(&i, a)
		case "-token":
			token = prox(&i, a)
		case "-hub":
			hubPath = prox(&i, a)
		case "-espera":
			o.Espera = dur(a, prox(&i, a))
		case "-ocioso":
			o.Ocioso = dur(a, prox(&i, a))
		case "-teto-idle":
			o.TetoIdle = dur(a, prox(&i, a))
		case "-timeout":
			o.Timeout = dur(a, prox(&i, a))
		case "-corpos":
			n, err := strconv.Atoi(prox(&i, a))
			if err != nil || n < 0 {
				die("-corpos exige um inteiro não negativo")
			}
			o.Corpos = n
		case "-externos":
			o.Externos = true
		case "-rolar":
			o.Rolar = true
		case "-cookies":
			o.Cookies = true
		case "-no-console":
			o.Console = false
		case "-aba":
			n, err := strconv.Atoi(prox(&i, a))
			if err != nil || n <= 0 {
				die("-aba exige o tabId (veja em list_pages)")
			}
			o.Aba = n
		case "-manter":
			o.Manter = true
		case "-escopo", "-scope":
			escopos = append(escopos, prox(&i, a))
		case "-allow-localhost":
			localhostK = true
		default:
			if strings.HasPrefix(a, "-") {
				die("opção desconhecida: %s", a)
			}
			alvos = append(alvos, a)
		}
	}

	if len(alvos) == 0 {
		usage()
		os.Exit(2)
	}

	jsonBegin(os.Args[1:])

	escopo, err := NovoEscopo(escopos, localhostK)
	if err != nil {
		fatal(err)
	}
	o.Escopo = escopo

	var validos []string
	for _, u := range alvos {
		u = normalizarURL(u)
		if _, err := escopo.Checa(u); err != nil {
			fmt.Fprintf(os.Stderr, "navcap: %v\n", err)
			emit("log", ev{"msg": err.Error(), "lvl": "error"})
			continue
		}
		validos = append(validos, u)
	}
	if len(validos) == 0 {
		fatal(fmt.Errorf("nenhuma URL dentro do escopo autorizado"))
	}

	if err := os.MkdirAll(o.Out, 0o755); err != nil {
		fatal(err)
	}

	hub, err := ConectarHub("127.0.0.1:"+porta, resolverToken(token), hubPath, o.Timeout)
	if err != nil {
		fatal(fmt.Errorf("%w\n  → o Chrome precisa estar aberto com a extensão 'LLM Browser Bridge' e o badge em 'on'", err))
	}
	defer hub.Fechar()

	var (
		okN      int
		arquivos int
		bytes    int64
	)
	for _, u := range validos {
		if !jsonOut {
			fmt.Printf("→ %s\n", u)
		}
		emit("log", ev{"msg": "capturando " + u, "lvl": "info"})

		r, err := Capturar(hub, u, o)
		if err != nil {
			fmt.Fprintf(os.Stderr, "navcap: %s: %v\n", u, err)
			emit("log", ev{"msg": u + ": " + err.Error(), "lvl": "error"})
			continue
		}
		okN++
		arquivos += len(r.Arquivos)
		bytes += r.Bytes

		emit("finding", ev{
			"ftype": "nav-captura", "sev": "info",
			"title": fmt.Sprintf("captura de navegador de %s: %d arquivo(s)", naoVazio(r.URLFinal, u), len(r.Arquivos)),
			"detail": "DOM renderizado, respostas de rede e bundles capturados com o navegador real — " +
				"é o conteúdo que o HTTP puro não alcança numa SPA",
			"url":  naoVazio(r.URLFinal, u),
			"alvo": r.Dir,
			"cmds": []string{"ctfmotor -loot-in " + r.Dir},
		})

		if !jsonOut {
			titulo := r.Titulo
			if titulo == "" {
				titulo = "(sem título)"
			}
			fmt.Printf("  %s — %s\n", titulo, statusTexto(r.Status))
			fmt.Printf("  %d requisição(ões) de rede, %d arquivo(s), %s em %s\n",
				r.Reqs, len(r.Arquivos), tamanho(r.Bytes), r.Dir)
		}
	}

	if okN == 0 {
		fatal(fmt.Errorf("nenhuma das %d URL(s) foi capturada", len(validos)))
	}

	emit("log", ev{"msg": fmt.Sprintf("%d página(s), %d arquivo(s) em %s", okN, arquivos, o.Out), "lvl": "info"})

	if !jsonOut {
		fmt.Printf("\n%d página(s), %d arquivo(s), %s em %s\n", okN, arquivos, tamanho(bytes), o.Out)
		fmt.Printf("analise com: ctfmotor -loot-in %s\n", o.Out)
	}
	jsonEnd(true, "")
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "navcap: %v\n", err)
	jsonEnd(false, err.Error())
	os.Exit(1)
}

func normalizarURL(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	if !strings.Contains(s, "://") {
		return "http://" + s
	}
	return s
}

func statusTexto(s int) string {
	if s == 0 {
		return "status desconhecido"
	}
	return "HTTP " + strconv.Itoa(s)
}

func tamanho(b int64) string {
	switch {
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}
