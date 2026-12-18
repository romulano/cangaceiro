package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

const versao = "1.0"

type saida struct {
	json bool
	n    int
}

func (s *saida) linha(m map[string]any) {
	if !s.json {
		return
	}
	m["tool"] = "wafw00f"
	b, _ := json.Marshal(m)
	fmt.Println(string(b))
}

func (s *saida) resultado(m map[string]any) {
	s.n++
	s.linha(m)
}

func (s *saida) humano(f string, a ...any) {
	if s.json {
		return
	}
	fmt.Printf(f+"\n", a...)
}

func uso() {
	fmt.Fprintf(os.Stderr, `wafw00f %s — identifica o WAF/CDN na frente de um alvo web

Porte fiel do WAFW00F: %d WAFs, mesmas assinaturas, mesma ordem de verificação.

USO
  wafw00f <url> [opções]

O QUE ELE FAZ
  Faz DOIS pedidos: um normal e um com três parâmetros carregando XSS, SQLi e
  LFI. Compara as duas respostas contra o catálogo de assinaturas — cabeçalho,
  cookie, status, razão e corpo. Se nenhuma bater, tenta a detecção genérica,
  que não nomeia o produto mas responde se HÁ algo filtrando.

  Rode-o ANTES do portscan: varrer as 65535 portas da borda de um CDN mede a
  infraestrutura do CDN, não o alvo — e gasta a corrida inteira nisso.

OPÇÕES
  -a                lista TODOS os WAFs que baterem (padrão: para no primeiro)
  -p <caminho>      caminho a testar                              (padrão: /)
  -H <n: v>         cabeçalho extra (repetível)
  -proxy <url>      proxy HTTP para os pedidos
  -timeout <dur>    timeout por pedido                            (padrão: 7s)
  -sem-redirect     não segue redirecionamento
  -sem-generico     não tenta a detecção genérica quando nada bate
  -lista            lista os WAFs detectáveis e sai
  -json             NDJSON em stdout (contrato em ../EVENTOS.md)
  -h                esta ajuda

SAÍDA NDJSON
  finding  ftype "waf-detectado" (sev info) por WAF identificado;
           ftype "waf-generico" (sev info) quando só a detecção genérica pegou.
  http     a resposta normal e a do ataque, com status e tamanho.

EXEMPLOS
  wafw00f https://exemplo.com.br/
  wafw00f https://exemplo.com.br/ -a -json
  wafw00f https://exemplo.com.br/ -p /login -H 'Cookie: sess=abc'

CRÉDITO
  Assinaturas de github.com/EnableSecurity/wafw00f (licença própria). Este
  binário é uma reimplementação em Go; ressincronize com: python3 gerar.py
`, versao, len(Deteccoes))
}

type listaHeaders [][2]string

func (l *listaHeaders) String() string { return "" }
func (l *listaHeaders) Set(v string) error {
	i := strings.Index(v, ":")
	if i < 0 {
		return fmt.Errorf("cabeçalho precisa ser 'Nome: valor', veio %q", v)
	}
	*l = append(*l, [2]string{strings.TrimSpace(v[:i]), strings.TrimSpace(v[i+1:])})
	return nil
}

func main() {
	var (
		todos       = flag.Bool("a", false, "lista todos os WAFs que baterem")
		caminho     = flag.String("p", "/", "caminho a testar")
		proxy       = flag.String("proxy", "", "proxy HTTP")
		timeout     = flag.Duration("timeout", 7*time.Second, "timeout por pedido")
		semRedirect = flag.Bool("sem-redirect", false, "não segue redirecionamento")
		semGenerico = flag.Bool("sem-generico", false, "não tenta a detecção genérica")
		lista       = flag.Bool("lista", false, "lista os WAFs detectáveis e sai")
		comoJSON    = flag.Bool("json", false, "NDJSON em stdout")
		extras      listaHeaders
	)
	flag.Var(&extras, "H", "cabeçalho extra 'Nome: valor'")
	flag.Usage = uso
	os.Args = append(os.Args[:1], reordenar(os.Args[1:])...)
	flag.Parse()

	if *lista {
		for _, d := range Deteccoes {
			fmt.Println(d.Nome)
		}
		return
	}
	if flag.NArg() < 1 {
		uso()
		os.Exit(2)
	}
	alvo := flag.Arg(0)
	if !strings.HasPrefix(alvo, "http://") && !strings.HasPrefix(alvo, "https://") {
		alvo = "https://" + alvo
	}

	s := &saida{json: *comoJSON}
	inicio := time.Now()
	s.linha(map[string]any{
		"kind": "begin", "v": 1, "argv": os.Args[1:],
		"start": inicio.UTC().Format(time.RFC3339),
	})
	fim := func(ok bool, erro string) {
		m := map[string]any{
			"kind": "end", "ok": ok, "count": s.n,
			"dur_ms": time.Since(inicio).Milliseconds(),
		}
		if erro != "" {
			m["err"] = erro
		}
		s.linha(m)
	}

	sonda := NovaSonda(alvo)
	sonda.Caminho = *caminho
	sonda.Timeout = *timeout
	sonda.Redirect = !*semRedirect
	sonda.Extra = extras
	sonda.Proxy = *proxy

	sonda.Normal = sonda.PedidoNormal()
	if sonda.Normal == nil {
		s.humano("[!] %s não respondeu ao pedido normal.", alvo)
		s.humano("[*] Isso já é sinal: %s", motivoConexao)
		s.resultado(map[string]any{
			"kind": "finding", "ftype": "waf-generico", "sev": "info",
			"url": alvo, "title": "alvo não respondeu ao pedido normal",
			"detail": motivoConexao,
		})
		fim(true, "")
		return
	}
	s.resultado(map[string]any{
		"kind": "http", "url": sonda.Normal.URL, "status": sonda.Normal.Status,
		"len": len(sonda.Normal.Corpo), "method": "GET",
	})

	sonda.Ataque = sonda.AtaqueCentral()
	if sonda.Ataque != nil {
		s.resultado(map[string]any{
			"kind": "http", "url": sonda.Ataque.URL, "status": sonda.Ataque.Status,
			"len": len(sonda.Ataque.Corpo), "method": "GET",
		})
	}

	var achados []string
	if sonda.Ataque != nil {
		for _, d := range Deteccoes {
			if d.Testa(sonda) {
				achados = append(achados, d.Nome)
				if !*todos {
					break
				}
			}
		}
	}

	for _, nome := range achados {
		s.humano("[+] O site %s está atrás do WAF %s.", alvo, nome)
		s.resultado(map[string]any{
			"kind": "finding", "ftype": "waf-detectado", "sev": "info",
			"url": alvo, "title": "WAF/CDN identificado: " + nome,
			"detail": "assinatura do WAFW00F casou com a resposta do alvo; " +
				"varredura de porta contra este IP mede a borda, não o alvo",
			"alvo": nome,
		})
	}

	if !*semGenerico && (len(achados) == 0 || *todos) {
		achou, motivo := sonda.Generico()
		if achou {
			s.humano("[*] O site %s parece estar atrás de um WAF ou solução de segurança.", alvo)
			s.humano("[~] Motivo: %s", motivo)
			s.resultado(map[string]any{
				"kind": "finding", "ftype": "waf-generico", "sev": "info",
				"url": alvo, "title": "há filtragem na frente do alvo (produto não identificado)",
				"detail": motivo,
			})
		} else if len(achados) == 0 {
			s.humano("[-] Nenhum WAF detectado em %s.", alvo)
		}
	}

	s.humano("[~] Pedidos feitos: %d", sonda.Pedidos)
	fim(true, "")
}

var flagsComValor = map[string]bool{
	"-p": true, "-H": true, "-proxy": true, "-timeout": true,
	"--p": true, "--H": true, "--proxy": true, "--timeout": true,
}

func reordenar(args []string) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if flagsComValor[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}
