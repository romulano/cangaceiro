package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	toolName = "mssqlprobe"
	version  = "1.0"
)

const ajuda = `mssqlprobe ` + version + ` — a credencial é aceita pelo SQL Server? (TDS, porta 1433)

Fala o protocolo nativo do MSSQL: pergunta a versão sem autenticação e, com
credencial, diz se o login foi ACEITO. Não executa consulta, não chama
xp_cmdshell e não enumera banco — ver "o que ele não faz".

USO
  mssqlprobe <alvo> [opções]                   # só o fingerprint (sem credencial)
  mssqlprobe <alvo> -u <user> -p <senha>
  mssqlprobe <alvo> -u <user> -P <arquivo>     # spray de senhas num usuário
  mssqlprobe <alvo> -U <arquivo> -p <senha>    # a mesma senha em vários usuários

ALVO
  IP ou host. Porta 1433 assumida; use ip:porta para outra.

AUTENTICAÇÃO
  -u <user>        usuário            | -U <arquivo>  lista de usuários
  -p <senha>       senha              | -P <arquivo>  lista de senhas
  -d <banco>       banco inicial                            (padrão: master)

OPÇÕES
  -pausa <d>       espera entre tentativas                   (padrão: 300ms)
  -max <n>         teto de tentativas no total               (padrão: 60)
  -timeout <d>     timeout por conexão                       (padrão: 8s)
  -json            NDJSON no stdout (contrato de ../EVENTOS.md)
  -q               só as linhas de resultado
  -h               esta ajuda

O QUE ELE NÃO FAZ, DE PROPÓSITO
  Executar comando. Autenticar e executar são autorizações diferentes, e o
  arsenal separa as duas em todo lugar. Com a credencial confirmada aqui, o
  passo seguinte é seu.

CUIDADO COM BLOQUEIO
  Senha errada em login do SQL Server não bloqueia conta por padrão, MAS
  bloqueia com CHECK_POLICY ligada (o padrão desde o SQL 2005). Daí o spray ser
  curto, sequencial e com pausa — e parar sozinho ao ver conta bloqueada.

SOBRE O ERRO 18456 E O "STATE"
  Medido contra um SQL Server 2022: o cliente remoto recebe SEMPRE state 1,
  que significa "nenhuma informação". Os estados que separariam "usuário não
  existe" de "senha errada" (2, 5, 8, 56) só vão para o LOG DO SERVIDOR — a
  Microsoft não os entrega a quem sonda de fora. Portanto este programa NÃO
  serve para enumerar contas, e o -U existe para espalhar uma senha, não para
  descobrir quem existe. A tradução dos estados continua aqui porque vale ao
  ler o log do SQL Server.

EXEMPLOS
  mssqlprobe 172.20.15.9
  mssqlprobe 172.20.15.9 -u sa -p 'Password123!'
  mssqlprobe 172.20.15.9 -u sa -P senhas.txt -json
  mssqlprobe 172.20.15.9 -U usuarios.txt -p 'Verao2026!' -pausa 1s
`

type saida struct {
	json bool
	q    bool
	n    int
	ini  time.Time
}

func (s *saida) linha(v map[string]any) {
	if !s.json {
		return
	}
	v["tool"] = toolName
	if b, err := json.Marshal(v); err == nil {
		fmt.Println(string(b))
	}
}

func (s *saida) texto(f string, a ...any) {
	if s.json || s.q {
		return
	}
	fmt.Printf(f+"\n", a...)
}

func (s *saida) log(msg, lvl string) {
	s.linha(map[string]any{"kind": "log", "msg": msg, "lvl": lvl})
	if !s.json && !s.q {
		fmt.Fprintln(os.Stderr, "[*] "+msg)
	}
}

func (s *saida) fim(ok bool, erro string) {
	m := map[string]any{"kind": "end", "ok": ok, "count": s.n,
		"dur_ms": time.Since(s.ini).Milliseconds()}
	if erro != "" {
		m["err"] = erro
	}
	s.linha(m)
}

func morrer(f string, a ...any) {
	fmt.Fprintf(os.Stderr, toolName+": "+f+"\n", a...)
	os.Exit(2)
}

func lerLista(caminho string) []string {
	b, err := os.ReadFile(caminho)
	if err != nil {
		morrer("lendo %s: %v", caminho, err)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimRight(l, "\r")
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
			out = append(out, l)
		}
	}
	return out
}

func main() {
	args := os.Args[1:]
	var (
		alvo, user, senha, banco string
		ulista, plista           string
		pausa                    = 300 * time.Millisecond
		prazo                    = 8 * time.Second
		max                      = 60
		comJSON, q               bool
	)
	prox := func(i *int, nome string) string {
		*i++
		if *i >= len(args) {
			morrer("%s exige um valor", nome)
		}
		return args[*i]
	}
	for i := 0; i < len(args); i++ {
		switch a := args[i]; a {
		case "-h", "--help":
			fmt.Print(ajuda)
			return
		case "-u":
			user = prox(&i, a)
		case "-U":
			ulista = prox(&i, a)
		case "-p":
			senha = prox(&i, a)
		case "-P":
			plista = prox(&i, a)
		case "-d":
			banco = prox(&i, a)
		case "-json":
			comJSON = true
		case "-q":
			q = true
		case "-max":
			n, err := strconv.Atoi(prox(&i, a))
			if err != nil || n <= 0 {
				morrer("-max espera um inteiro positivo")
			}
			max = n
		case "-pausa":
			d, err := time.ParseDuration(prox(&i, a))
			if err != nil || d < 0 {
				morrer("-pausa espera uma duração (ex.: 500ms, 2s)")
			}
			pausa = d
		case "-timeout":
			d, err := time.ParseDuration(prox(&i, a))
			if err != nil || d <= 0 {
				morrer("-timeout espera uma duração positiva")
			}
			prazo = d
		default:
			if strings.HasPrefix(a, "-") {
				morrer("opção desconhecida: %s (use -h)", a)
			}
			if alvo != "" {
				morrer("mais de um alvo (%q e %q); este programa sonda um por vez", alvo, a)
			}
			alvo = a
		}
	}
	if alvo == "" {
		fmt.Fprint(os.Stderr, ajuda)
		os.Exit(2)
	}
	if _, _, err := net.SplitHostPort(alvo); err != nil {
		alvo = net.JoinHostPort(alvo, "1433")
	}
	if banco == "" {
		banco = "master"
	}

	s := &saida{json: comJSON, q: q, ini: time.Now()}
	s.linha(map[string]any{"kind": "begin", "v": 1, "argv": args,
		"start": s.ini.UTC().Format(time.RFC3339)})

	host, portaStr, _ := net.SplitHostPort(alvo)
	porta, _ := strconv.Atoi(portaStr)

	usuarios := []string{}
	if ulista != "" {
		usuarios = lerLista(ulista)
	} else if user != "" {
		usuarios = []string{user}
	}
	senhas := []string{}
	if plista != "" {
		senhas = lerLista(plista)
	} else if senha != "" {
		senhas = []string{senha}
	}

	srv, _, err := Testar(alvo, "", "", banco, prazo)
	if err != nil {
		s.log(fmt.Sprintf("%s não respondeu como SQL Server: %v", alvo, err), "error")
		s.fim(false, err.Error())
		os.Exit(1)
	}
	s.n++
	s.linha(map[string]any{
		"kind": "port", "host": host, "port": porta, "proto": "tcp", "state": "open",
		"service": "ms-sql-s", "banner": "SQL Server " + srv.Versao,
	})
	s.texto("servidor  %s  ·  versão %s  ·  criptografia %s", alvo, srv.Versao, srv.CriptoNome)
	if srv.Instancia != "" {
		s.texto("instância %s", srv.Instancia)
	}
	s.log(fmt.Sprintf("SQL Server %s em %s; criptografia: %s", srv.Versao, alvo, srv.CriptoNome), "info")

	if len(usuarios) == 0 || len(senhas) == 0 {
		s.texto("\nsem credencial para testar (use -u/-U e -p/-P).")
		s.fim(true, "")
		return
	}

	tentativas, achadas := 0, 0
	for _, se := range senhas {
		for _, us := range usuarios {
			if tentativas >= max {
				s.log(fmt.Sprintf("teto de %d tentativas atingido; parando", max), "warn")
				s.texto("\n%d tentativa(s), %d credencial(is) válida(s).", tentativas, achadas)
				s.fim(true, "")
				return
			}
			tentativas++
			_, v, err := Testar(alvo, us, se, banco, prazo)
			if err != nil {
				s.log(fmt.Sprintf("%s: %v", us, err), "warn")
				time.Sleep(pausa)
				continue
			}
			switch {
			case v.Aceita:
				achadas++
				s.n += 2
				s.linha(map[string]any{
					"kind": "cred", "user": us, "secret": se, "type": "password",
					"service": "mssql", "target": alvo, "valid": true,
				})
				s.linha(map[string]any{
					"kind": "finding", "ftype": "mssql-login-fraco", "sev": "crit",
					"title": fmt.Sprintf("credencial de SQL Server aceita: %s", us),
					"detail": fmt.Sprintf("o login %q foi ACEITO em %s (SQL Server %s). "+
						"Com acesso ao banco, o caminho usual é ler os dados e, se a conta tiver "+
						"privilégio, habilitar xp_cmdshell — nenhuma das duas coisas foi feita por "+
						"esta ferramenta.", us, alvo, srv.Versao),
					"host": host, "port": porta, "alvo": us,
					"cmds": []string{fmt.Sprintf("mssqlprobe %s -u %s -p '%s'", alvo, us, se)},
				})
				s.texto("  ✓ ACEITA   %s : %s", us, se)
			case v.Numero == 18486 || v.Estado == 7:
				s.log(fmt.Sprintf("conta %q bloqueada ou desabilitada (erro %d, state %d) — interrompendo",
					us, v.Numero, v.Estado), "error")
				s.fim(true, "")
				return
			default:
				motivo := motivoDoEstado(v.Estado)
				if motivo == "" {
					s.texto("  ✗ %-24s erro %d state %d", us+":"+se, v.Numero, v.Estado)
					break
				}
				s.texto("  ✗ %-24s %s", us+":"+se, motivo)
				if v.Estado == 8 || v.Estado == 56 {
					s.n++
					s.linha(map[string]any{
						"kind": "finding", "ftype": "mssql-usuario-existe", "sev": "info",
						"title": fmt.Sprintf("login de SQL Server existe: %s", us),
						"detail": fmt.Sprintf("o servidor respondeu 18456 state %d, que separa "+
							"'senha errada' de 'usuário inexistente'", v.Estado),
						"host": host, "port": porta, "alvo": us,
					})
				}
			}
			time.Sleep(pausa)
		}
	}
	s.texto("\n%d tentativa(s), %d credencial(is) válida(s).", tentativas, achadas)
	s.fim(true, "")
}
