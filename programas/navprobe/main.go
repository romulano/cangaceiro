package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const uso = `navprobe — testa pelo navegador o que o HTTP puro não alcança

Roda cenários (JSON) contra um alvo usando o SEU Chrome, pela extensão do
LLM Browser Bridge — a mesma ponte que o navcap e os clientes MCP usam. O que o
navcap faz é CAPTURAR a página; o navprobe faz PERGUNTAS a ela:

  · o login é validado no servidor, ou só na tela?
  · a API responde se eu tirar o header que o próprio front manda?
  · que rota o bundle chama depois do render, que wordlist nenhuma alcança?
  · o menu esconde item por permissão do cliente — e se eu reabilitar?

USO
  navprobe -u https://alvo/painel/ -escopo 10.0.0.0/8
  navprobe -u http://alvo.lab -cenarios ../ctfmotor/cenarios -json
  navprobe -listar                       # o que está disponível, e o que cada um pergunta

OPÇÕES
  -u, --url <url>     alvo (obrigatório, salvo com -listar)
  -cenarios <dir>     pasta dos cenários .json        (padrão: ../ctfmotor/cenarios)
  -so <id,id>         roda só estes cenários
  -pular <id,id>      pula estes
  -listar             lista os cenários e sai, sem tocar em nada
  -fato <ft,ft>       ftypes que o motor já registrou (satisfaz o requer_fato do cenário)
  -intrusivo          libera cenário que ESCREVE no alvo   (padrão: pula, dizendo por quê)
  -escopo <cidr,...>  amplia o escopo além de 172.16.0.0/12
  -localhost          permite 127.0.0.1/::1 (fora do escopo por padrão)
  -timeout <dur>      teto por comando na extensão          (padrão: 30s)
  -porta <n>          porta do hub                          (padrão: $BRIDGE_PORT ou 8777)
  -token <t>          token do bridge          (padrão: $BRIDGE_TOKEN ou ~/.llm-browser-bridge/token)
  -hub <caminho>      hub.js a subir se ninguém subiu       (padrão: $BRIDGE_HUB)
  -json               emite NDJSON (contrato de ../EVENTOS.md)
  -h                  esta ajuda

O TRILHO
  Quem visita a página é o SEU navegador, com as SUAS sessões abertas. Por isso:

   · o escopo é conferido DUAS vezes — antes de navegar e sobre a URL final,
     depois do redirect. Alvo que responda 302 para um site real faria o
     navegador segui-lo já autenticado como você;
   · cada cenário abre a própria aba e a fecha no fim, mesmo falhando;
   · cenário que escreve no alvo só roda com -intrusivo, e sem a flag o motivo
     de ter sido pulado sai por extenso — pular em silêncio faria "não achei
     nada" parecer resultado.

PRÉ-REQUISITO
  Chrome aberto, extensão do bridge carregada, badge em on.
`

func main() {
	var (
		urls      multiFlag
		dirCen    = flag.String("cenarios", "", "pasta dos cenários .json")
		so        = flag.String("so", "", "roda só estes cenários (ids separados por vírgula)")
		pular     = flag.String("pular", "", "pula estes cenários")
		listar    = flag.Bool("listar", false, "lista os cenários e sai")
		fatos     = flag.String("fato", "", "ftypes já registrados pelo motor")
		intrusivo = flag.Bool("intrusivo", false, "libera cenário que escreve no alvo")
		escopoEx  = flag.String("escopo", "", "amplia o escopo (CIDR ou IP, vírgula)")
		localhost = flag.Bool("localhost", false, "permite 127.0.0.1/::1")
		timeout   = flag.Duration("timeout", 30*time.Second, "teto por comando")
		porta     = flag.Int("porta", portaPadrao(), "porta do hub")
		token     = flag.String("token", "", "token do bridge")
		hub       = flag.String("hub", os.Getenv("BRIDGE_HUB"), "hub.js a subir")
		usarJSON  = flag.Bool("json", false, "emite NDJSON")
		verboso   = flag.Bool("v", false, "mostra o que cada passo viu")
	)
	flag.Var(&urls, "u", "alvo")
	flag.Var(&urls, "url", "alvo")
	flag.Usage = func() { fmt.Fprint(os.Stderr, uso) }
	flag.Parse()

	jsonOut = *usarJSON
	jsonBegin(os.Args[1:])

	if err := rodar(opcoes{
		urls: append([]string(urls), flag.Args()...), dirCen: *dirCen,
		so: *so, pular: *pular, listar: *listar, fatos: *fatos,
		intrusivo: *intrusivo, escopoEx: *escopoEx, localhost: *localhost,
		timeout: *timeout, porta: *porta, token: *token, hub: *hub,
		verboso: *verboso,
	}); err != nil {
		fmt.Fprintln(os.Stderr, "erro:", err)
		jsonEnd(false, err.Error())
		os.Exit(1)
	}
	jsonEnd(true, "")
}

type opcoes struct {
	urls              []string
	dirCen, so, pular string
	fatos             string
	listar, intrusivo bool
	escopoEx          string
	localhost         bool
	timeout           time.Duration
	porta             int
	token, hub        string
	verboso           bool
}

func rodar(o opcoes) error {
	cenarios, err := CarregarCenarios(resolverDirCenarios(o.dirCen))
	if err != nil {
		return err
	}
	cenarios = filtrar(cenarios, o.so, o.pular)
	if len(cenarios) == 0 {
		return fmt.Errorf("nenhum cenário sobrou depois de -so/-pular")
	}

	if o.listar {
		listarCenarios(cenarios)
		return nil
	}
	if len(o.urls) == 0 {
		return fmt.Errorf("informe o alvo com -u (ou -listar para só ver os cenários)")
	}

	escopo, err := NovoEscopo(split(o.escopoEx), o.localhost)
	if err != nil {
		return err
	}
	conhecidos := map[string]bool{}
	for _, f := range split(o.fatos) {
		conhecidos[f] = true
	}

	addr := fmt.Sprintf("127.0.0.1:%d", o.porta)
	hubPath := o.hub
	if hubPath == "" {
		hubPath = hubPadrao
	}
	h, err := ConectarHub(addr, resolverToken(o.token), hubPath, o.timeout)
	if err != nil {
		return err
	}
	defer h.Fechar()

	total, confirmados, semResposta := 0, 0, 0
	for _, alvo := range o.urls {
		if _, err := escopo.Checa(alvo); err != nil {
			return fmt.Errorf("alvo fora do escopo: %w", err)
		}
		r := &Runner{hub: h, escopo: escopo, alvo: alvo, intrusivo: o.intrusivo,
			timeout: o.timeout, log: logf}

		infof("alvo %s — %d cenário(s)", alvo, len(cenarios))
		for _, c := range cenarios {
			ex := r.Rodar(c, conhecidos)
			total++
			relatar(ex, alvo, o.verboso)
			switch {
			case ex.Confirmou:
				confirmados++
			case ex.Pulado != "" || ex.Interrompido != "" || ex.Erro != nil:
				semResposta++
			}
		}
	}
	infof("%d cenário(s): %d confirmado(s), %d negativo(s), %d sem resposta (pulado, não se aplica ou erro)",
		total, confirmados, total-confirmados-semResposta, semResposta)
	return nil
}

func relatar(ex *Execucao, alvo string, verboso bool) {
	c := ex.Cenario

	saida := os.Stdout
	if jsonOut {
		saida = os.Stderr
	}
	p := func(f string, a ...any) { fmt.Fprintf(saida, f, a...) }

	if verboso && ex.Rodou {
		for _, passo := range c.Passos {
			if passo.Nome == "" {
				continue
			}
			v, visto := ex.Vars[passo.Nome]
			if !visto {
				p("      · %-16s (passo não rodou)\n", passo.Nome)
				continue
			}
			p("      · %-16s %s\n", passo.Nome, resumoValor(v))
		}
	}
	switch {
	case ex.Pulado != "":
		p("  ⊘ %-28s pulado: %s\n", c.ID, ex.Pulado)
		emit("log", ev{"cenario": c.ID, "estado": "pulado", "motivo": ex.Pulado})

	case ex.Erro != nil:
		p("  ✗ %-28s %v\n", c.ID, ex.Erro)
		emit("log", ev{"cenario": c.ID, "estado": "erro", "motivo": ex.Erro.Error()})

	case ex.Interrompido != "":
		p("  ⊘ %-28s não se aplica: %s\n", c.ID, ex.Interrompido)
		emit("log", ev{"cenario": c.ID, "estado": "nao-se-aplica", "motivo": ex.Interrompido})

	case ex.Confirmou:
		detalhe := interpolar(c.Confirma.Detalhe, ex.Vars, alvo)
		p("  ✓ %-28s %s [%s]\n", c.ID, c.Confirma.Titulo, c.Confirma.Sev)
		if detalhe != "" {
			p("      %s\n", detalhe)
		}
		f := ev{
			"ftype": c.Confirma.FType, "sev": c.Confirma.Sev,
			"title": c.Confirma.Titulo, "detail": detalhe,
			"url": alvo, "alvo": c.ID,
		}
		if len(c.Confirma.Cmds) > 0 {
			var cmds []string
			for _, cmd := range c.Confirma.Cmds {
				cmds = append(cmds, interpolar(cmd, ex.Vars, alvo))
			}
			f["cmds"] = cmds
		}
		emit("finding", f)

	default:
		p("  · %-28s não confirmou (%s foi falso)\n", c.ID, c.Confirma.Se)
		emit("log", ev{"cenario": c.ID, "estado": "negativo"})
	}
}

func listarCenarios(cs []*Cenario) {
	fmt.Printf("%d cenário(s):\n\n", len(cs))
	for _, c := range cs {
		marca := ""
		if c.Quando.Intrusivo {
			marca = "  [intrusivo — exige -intrusivo]"
		} else if c.Quando.MudaEstadoLocal {
			marca = "  [mexe no armazenamento do seu navegador]"
		}
		fmt.Printf("  %-28s %s%s\n", c.ID, c.Titulo, marca)
		if c.Porque != "" {
			fmt.Printf("  %-28s   %s\n", "", primeiraLinha(c.Porque))
		}
		if len(c.Quando.RequerFato) > 0 {
			fmt.Printf("  %-28s   requer: %s\n", "", strings.Join(c.Quando.RequerFato, ", "))
		}
		fmt.Println()
	}
}

func filtrar(cs []*Cenario, so, pular string) []*Cenario {
	inc, exc := map[string]bool{}, map[string]bool{}
	for _, s := range split(so) {
		inc[s] = true
	}
	for _, s := range split(pular) {
		exc[s] = true
	}
	var out []*Cenario
	for _, c := range cs {
		if len(inc) > 0 && !inc[c.ID] {
			continue
		}
		if exc[c.ID] {
			continue
		}
		out = append(out, c)
	}
	return out
}

func resolverDirCenarios(flagDir string) string {
	if flagDir != "" {
		return flagDir
	}
	if d := os.Getenv("NAVPROBE_CENARIOS"); d != "" {
		return d
	}
	candidatos := []string{"cenarios", "../ctfmotor/cenarios"}
	if exe, err := os.Executable(); err == nil {
		base := filepath.Dir(exe)
		candidatos = append(candidatos,
			filepath.Join(base, "cenarios"),
			filepath.Join(base, "..", "ctfmotor", "cenarios"))
	}
	for _, c := range candidatos {
		if st, err := os.Stat(c); err == nil && st.IsDir() {
			return c
		}
	}
	return "../ctfmotor/cenarios"
}

func portaPadrao() int {
	if v := os.Getenv("BRIDGE_PORT"); v != "" {
		var n int
		if _, err := fmt.Sscanf(v, "%d", &n); err == nil && n > 0 {
			return n
		}
	}
	return 8777
}

func split(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func primeiraLinha(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 96 {
		return s[:93] + "..."
	}
	return s
}

func infof(f string, a ...any) { fmt.Fprintf(os.Stderr, "[*] "+f+"\n", a...) }
func logf(f string, a ...any)  { fmt.Fprintf(os.Stderr, f+"\n", a...) }

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }
