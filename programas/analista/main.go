package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const versao = "1.0"

func uso() {
	fmt.Fprint(os.Stderr, `analista — modo IA: julga achado, escolhe passo, propõe teste

USO
  analista validar  -achado <arq|-> [-contexto <arq>]
  analista escolher -estado <arq|-> [-feito <arq>]
  analista propor   -achado <arq|-> [-contexto <arq>] [-catalogo <arq>]
  analista relatorio -fatos <arq> [-trilha <arq>] [-meta <arq>]
  analista observar -eventos <arq> [-fila <arq>] [-desde N] [-so-opinar]
  analista servir -sock <caminho>
  analista modelos [-backend <nome>]   os modelos que o backend serve
  analista ping
  analista config

COMANDOS
  validar    julga um achado (JSON como a ferramenta emitiu) e devolve veredito:
             confirmado | provavel | duvidoso | falso-positivo, com o que falta
             provar e qual controle negativo fecharia a prova. Achado de segredo
             (token em JS, chave de API, usuário+senha) vem com o objeto
             "segredo": de onde é, o que abre e se foi validado — e, sem
             medição, a severidade não passa de "low"
  escolher   dado o estado do alvo, diz qual ferramenta rodar agora e por quê
  propor     propõe testes que o catálogo de regras não cobre
  forjar     recebe pelo stdin uma lacuna do arsenal (host, porta, serviço,
             banner, classe e a lista do que já existe em programas/) e devolve
             o main.go de uma ferramenta de sonda em Go, stdlib pura, junto com
             o argv e a imagem Docker do alvo falso em que ela deve estrear.
             Ela devolve TEXTO: quem grava, compila e testa é o ctfmotor
  relatorio  escreve o relatório de entrega a partir dos fatos da corrida, no
             formato que o painel renderiza. Nada que não esteja nos fatos entra
             no documento: achado sem prova vai para "Hipóteses descartadas"
  observar   segue o canal de eventos de uma corrida do ctfmotor e, nos gatilhos,
             consulta a IA e escreve as ações na fila de entrada do motor.
             Gatilhos: achado sev>=med, ferramenta que rodou e não virou fato,
             corrida emperrada, orçamento em 50%/80%, ponto fixo
  servir     sobe o auditor de esteira num socket unix e atende os gates do
             motor até o fim da corrida, mantendo a memória do que já decidiu
  replay     relê as decisões gravadas com -gravar e reexecuta a DECODIFICAÇÃO
             com o código de hoje, dizendo o que mudou. Não chama o modelo:
             custa zero token. É o que responde "a linha que eu acabei de mexer
             no prompt alteraria o veredito de alguma corrida passada?".
             Sai com 1 quando algo mudou
  ping       confere se a IA configurada responde
  config     imprime a configuração efetiva (com os padrões preenchidos)

OPÇÕES
  -config <arq>    arquivo de configuração   (padrão: ./analista.json, ou $ANALISTA_CONFIG)
  -backend <nome>  sobrescreve o backend do config (hermes, ollama, openai, comando)
  -teto <dur>      quanto tempo quem chamou reservou (ex.: 8m). Vira o prazo desta
                   execução E o teto do trabalho agendado no servidor
  -programas <dir> raiz das ferramentas, para a lista branca  (padrão: o pai deste binário)
  -escopo <lista>  hosts/CIDRs que a IA pode citar, separados por vírgula
  -instrucao <txt> instrução do operador para esta corrida: credencial de teste, o
                   que já se sabe, o que perseguir. Entra no prompt de sistema e
                   NÃO afrouxa os trilhos
  -instrucao-arq <arq>  o mesmo, lido de um arquivo (para texto longo, ou para não
                   deixar a senha no ps)
  -respostas-arq <arq>  as perguntas que a IA já fez nesta corrida e que o
                   operador respondeu, como [{"pergunta":"…","resposta":"…"}].
                   Sempre por arquivo: a resposta mais provável é uma credencial
  -gravar <dir>    grava cada decisão em <dir>/chamadas.ndjson (0600), para o
                   replay poder reexecutá-la depois de você mexer no prompt.
                   Desligado por padrão: o arquivo carrega o achado, e o achado
                   pode carregar o segredo que a ferramenta encontrou
  -json            saída NDJSON (contrato de ../EVENTOS.md)
  -eventos <arq>   (observar) o canal NDJSON escrito pelo ctfmotor
  -fila <arq>      (observar) onde escrever as ações propostas
  -sock <caminho>  (servir) socket unix onde o motor faz as perguntas de gate
  -desde <n>       (observar) retoma a partir do evento n     (padrão: do começo)
  -so-opinar       (observar) não escreve na fila; só anuncia o que proporia
  -h, --help       esta ajuda

ENTRADA
  -achado/-estado aceitam caminho de arquivo ou "-" para ler o stdin.
  O formato é o JSON que as ferramentas do repositório já emitem: um evento
  `+"`finding`"+` para validar/propor, o motor-fatos.json para escolher.

CONFIGURAÇÃO
  Sem arquivo, fala com o bridge hermes-uses-claude-code-flow em
  http://127.0.0.1:8765/run — o contrato de docs/CONTRATO-HERMES.md.
  O analista.json descreve os DOIS lados da conversa: em `+"`corpo`"+` você diz em
  qual campo o prompt entra, e em `+"`resposta.texto`"+` onde ler o que voltou. Com
  isso, qualquer IA local que fale HTTP+JSON serve. Ver README.md.

TRILHOS (não configuráveis para afrouxar)
  A IA PROPÕE; ela nunca executa. Só ferramenta compilada em programas/ pode ser
  proposta; sshcred, privesc, revlistener e tcprelay nunca; taxa acima do teto é
  BAIXADA ao teto; alvo fora do escopo informado é recusado. Cada recusa vira um
  evento `+"`recusa`"+` — o que a IA pediu e não pôde fazer é a informação mais
  importante que este programa produz.

EXEMPLOS
  # julgar um achado que o motor gravou
  jq -c 'select(.kind=="finding")' ctf-01/logs/json/*.json | head -1 | analista validar -achado -

  # o que rodar agora, dado tudo que já se sabe
  analista escolher -estado ctf-01/motor-fatos.json

  # o que o catálogo não cobriria
  analista propor -achado ach.json -contexto ctf-01/motor-fatos.json

  # dizendo à IA o que só você sabe (a credencial de teste que já lhe deram)
  analista propor -achado ach.json -instrucao 'login em /admin com teste/teste123 — a conta é de teste, pode usar'
`)
}

func morrer(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "analista: "+f+"\n", a...)
	os.Exit(2)
}

func main() {
	argv := os.Args[1:]
	if len(argv) == 0 {
		uso()
		os.Exit(2)
	}
	comando := argv[0]
	if comando == "-h" || comando == "--help" || comando == "help" {
		uso()
		return
	}

	var (
		arqConfig, backend, programas, escopo, modeloPing string
		achado, contexto, estado, feito, cat              string
		eventos, filaArq, trilha, metaArq                 string
		instrucao, instrucaoArq, respostasArq             string
		gravarDir                                         string
		sock                                              string
		desde                                             int64
		soOpinar, comJSON                                 bool
		teto                                              time.Duration
	)
	prox := func(i *int, nome string) string {
		*i++
		if *i >= len(argv) {
			morrer("%s exige um valor", nome)
		}
		return argv[*i]
	}
	for i := 1; i < len(argv); i++ {
		switch a := argv[i]; a {
		case "-teto":
			v := prox(&i, a)
			d, err := time.ParseDuration(v)
			if err != nil || d <= 0 {
				morrer("-teto espera duração positiva (ex.: 8m), veio %q", v)
			}
			teto = d
		case "-config":
			arqConfig = prox(&i, a)
		case "-backend":
			backend = prox(&i, a)
		case "-modelo":
			modeloPing = prox(&i, a)
		case "-programas":
			programas = prox(&i, a)
		case "-escopo":
			escopo = prox(&i, a)
		case "-instrucao":
			instrucao = prox(&i, a)
		case "-instrucao-arq":
			instrucaoArq = prox(&i, a)
		case "-respostas-arq":
			respostasArq = prox(&i, a)
		case "-gravar":
			gravarDir = prox(&i, a)
		case "-achado":
			achado = prox(&i, a)
		case "-contexto":
			contexto = prox(&i, a)
		case "-estado":
			estado = prox(&i, a)
		case "-feito":
			feito = prox(&i, a)
		case "-catalogo":
			cat = prox(&i, a)
		case "-eventos":
			eventos = prox(&i, a)
		case "-fatos":
			estado = prox(&i, a)
		case "-trilha":
			trilha = prox(&i, a)
		case "-meta":
			metaArq = prox(&i, a)
		case "-fila":
			filaArq = prox(&i, a)
		case "-sock":
			sock = prox(&i, a)
		case "-desde":
			v := prox(&i, a)
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				morrer("-desde espera um número >= 0, veio %q", v)
			}
			desde = n
		case "-so-opinar":
			soOpinar = true
		case "-json":
			comJSON = true
		case "-h", "--help":
			uso()
			return
		default:
			morrer("opção desconhecida: %s", a)
		}
	}

	cfg, err := CarregarConfig(arqConfig, arqConfig != "")
	if err != nil {
		morrer("%v", err)
	}
	if backend != "" {
		cfg.Backend = backend
		if err := cfg.Valida(); err != nil {
			morrer("%v", err)
		}
	}
	if programas == "" {
		programas = raizProgramas()
	}

	saida := NovaSaida(comJSON)
	saida.Begin(os.Args[1:])

	ctx, parar := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer parar()
	if teto > 0 {
		var expirar context.CancelFunc
		ctx, expirar = context.WithTimeout(ctx, teto)
		defer expirar()
	}

	trilhos := NovosTrilhos(cfg, programas, listaDe(escopo))
	a, err := NovoAnalista(cfg, trilhos, linhasDe(cat), saida)
	if err != nil {
		saida.End(false, err.Error())
		morrer("%v", err)
	}
	if gravarDir != "" && comando != "replay" {
		g, err := NovoGravador(gravarDir)
		if err != nil {
			morrer("%v", err)
		}
		a.ComGravador(g)
		saida.Log("gravando as decisões em "+g.Caminho(), "info")
	}
	a.ComInstrucao(juntar(instrucao, arquivoOpcional(instrucaoArq)))
	if respostasArq != "" {
		pares, err := lerRespostas(respostasArq)
		if err != nil {
			saida.Log("respostas do operador ignoradas: "+err.Error(), "aviso")
		} else if len(pares) > 0 {
			a.ComRespostas(pares)
			saida.Log(fmt.Sprintf("%d resposta(s) do operador em vigor", len(a.respostas)), "info")
		}
	}
	if a.instrucao != "" {
		saida.Log(fmt.Sprintf("instrução do operador em vigor (%d caracteres)", len(a.instrucao)), "info")
	}

	falhar := func(err error) {
		saida.End(false, err.Error())
		fmt.Fprintf(os.Stderr, "analista: %v\n", err)
		os.Exit(1)
	}

	switch comando {
	case "replay":
		alvo := gravarDir
		if alvo == "" {
			alvo = estado
		}
		if alvo == "" {
			morrer("replay exige o diretório gravado: `analista replay -gravar <dir>`")
		}
		arq := alvo
		if st, err := os.Stat(alvo); err == nil && st.IsDir() {
			arq = filepath.Join(alvo, "chamadas.ndjson")
		}
		r, err := Replay(a, arq)
		if err != nil {
			falhar(err)
		}
		r.Relatar(os.Stdout)
		saida.End(len(r.Diferentes) == 0, "")
		if len(r.Diferentes) > 0 {
			os.Exit(1)
		}
		return
	case "validar":
		if achado == "" {
			morrer("validar exige -achado <arq|->")
		}
		if _, err := a.Validar(ctx, ler(achado), lerOpcional(contexto)); err != nil {
			falhar(err)
		}
	case "escolher":
		if estado == "" {
			morrer("escolher exige -estado <arq|->")
		}
		if _, err := a.Escolher(ctx, ler(estado), lerOpcional(feito)); err != nil {
			falhar(err)
		}
	case "propor":
		if achado == "" {
			morrer("propor exige -achado <arq|->")
		}
		if _, err := a.Propor(ctx, ler(achado), lerOpcional(contexto)); err != nil {
			falhar(err)
		}
	case "provar":
		entradaB, err := io.ReadAll(os.Stdin)
		if err != nil || len(strings.TrimSpace(string(entradaB))) == 0 {
			morrer("provar lê o pedido (cve, descricao) pelo stdin")
		}
		prova, err := a.Provar(ctx, string(entradaB))
		if err != nil {
			falhar(err)
		} else if !saida.json {
			fmt.Fprintln(saida.texto, prova)
		}
	case "forjar":
		entrada, err := io.ReadAll(os.Stdin)
		if err != nil || len(strings.TrimSpace(string(entrada))) == 0 {
			morrer("forjar exige a lacuna em JSON pelo stdin")
		}
		if _, err := a.Forjar(ctx, string(entrada)); err != nil {
			falhar(err)
		}
	case "relatorio":
		if estado == "" {
			morrer("relatorio exige -fatos <arq|-> (o motor-fatos.json da corrida)")
		}
		if _, err := a.Relatorio(ctx, ler(estado), lerOpcional(trilha), lerOpcional(metaArq)); err != nil {
			falhar(err)
		}
	case "observar":
		if eventos == "" {
			morrer("observar exige -eventos <arq> (o canal escrito pelo ctfmotor)")
		}
		obs := NovoObservador(a, saida, eventos, filaArq, desde, soOpinar || filaArq == "")
		if err := obs.Rodar(ctx); err != nil {
			falhar(err)
		}
	case "servir":
		if err := Servir(ctx, a, saida, sock); err != nil {
			falhar(err)
		}
	case "ping":
		if err := ping(ctx, a, saida, cfg, modeloPing); err != nil {
			falhar(err)
		}
	case "modelos":
		nome := backend
		if nome == "" {
			nome = cfg.Backend
		}
		ms, err := listarModelos(ctx, cfg, nome)
		if err != nil {
			falhar(err)
		}
		for _, m := range ms {
			saida.linha(map[string]any{"kind": "modelo", "id": m.ID, "fonte": m.Fonte, "descr": m.Descr, "backend": nome})
			if !saida.json {
				fmt.Fprintf(saida.texto, "  %-24s %s %s\n", m.ID, m.Fonte, m.Descr)
			}
		}
	case "config":
		saida.End(true, "")
		b, _ := json.MarshalIndent(cfg, "", "  ")
		fmt.Println(string(b))
		return
	default:
		morrer("comando desconhecido: %s (use validar, escolher, propor, provar, observar, servir, replay, ping, modelos ou config)", comando)
	}
	saida.End(true, "")
}

func ping(ctx context.Context, a *Analista, s *Saida, cfg *Config, soModelo string) error {
	if len(cfg.Modelos) > 0 || soModelo != "" {
		return pingModelos(ctx, a, s, cfg, soModelo)
	}
	s.Log(fmt.Sprintf("backend %q (%s) — %s", cfg.Backend, cfg.Ativo().Tipo, destinoDe(cfg.Ativo())), "info")
	r, err := a.cli.Perguntar(ctx, "validar",
		"Responda somente com JSON.",
		`Responda exatamente: {"ok": true, "diga": "pronto"}`)
	if err != nil {
		return err
	}
	var eco struct {
		OK   bool   `json:"ok"`
		Diga string `json:"diga"`
	}
	if err := decodificar(r.Texto, &eco); err != nil {
		s.Log("a IA respondeu, mas não em JSON — o mapeamento `resposta.texto` pode estar errado", "warn")
		s.Log("veio: "+primeirasLinhas(r.Texto, 3), "warn")
		return err
	}
	s.Log(fmt.Sprintf("ok — %s%s respondeu em %dms", r.Backend, sufixoModelo(r.Modelo), r.DurMS), "info")
	return nil
}

func destinoDe(b Backend) string {
	if b.Tipo == "comando" {
		return strings.Join(b.Argv, " ")
	}
	return b.URL
}

func raizProgramas() string {
	if exe, err := os.Executable(); err == nil {
		d := filepath.Dir(exe)
		if filepath.Base(d) == "analista" {
			return filepath.Dir(d)
		}
		return d
	}
	wd, _ := os.Getwd()
	return wd
}

func ler(caminho string) string {
	if caminho == "-" {
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			morrer("stdin: %v", err)
		}
		return string(b)
	}
	b, err := os.ReadFile(caminho)
	if err != nil {
		morrer("%v", err)
	}
	return string(b)
}

func lerOpcional(caminho string) string {
	if caminho == "" {
		return "(não informado)"
	}
	return ler(caminho)
}

func lerRespostas(caminho string) ([]ParRespondido, error) {
	b, err := os.ReadFile(caminho)
	if err != nil {
		return nil, err
	}
	var pares []ParRespondido
	if err := json.Unmarshal(b, &pares); err != nil {
		return nil, fmt.Errorf("%s: %w", caminho, err)
	}
	return pares, nil
}

func arquivoOpcional(caminho string) string {
	if strings.TrimSpace(caminho) == "" {
		return ""
	}
	return ler(caminho)
}

func juntar(partes ...string) string {
	var vivas []string
	for _, p := range partes {
		if p = strings.TrimSpace(p); p != "" {
			vivas = append(vivas, p)
		}
	}
	return strings.Join(vivas, "\n\n")
}

func listaDe(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func linhasDe(caminho string) []string {
	if caminho == "" {
		return nil
	}
	var out []string
	for _, l := range strings.Split(ler(caminho), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func pingModelos(ctx context.Context, a *Analista, s *Saida, cfg *Config, soModelo string) error {
	nomes := cfg.nomesDeModelos()
	if soModelo != "" {
		if _, ok := cfg.Modelos[soModelo]; !ok {
			return fmt.Errorf("modelo %q não está em `modelos`", soModelo)
		}
		nomes = []string{soModelo}
	}
	var falhos []string
	for _, n := range nomes {
		m := cfg.Modelos[n]
		inicio := time.Now()
		r, err := a.cli.perguntarModelo(ctx, n, "validar", "Responda somente com JSON.",
			`Responda exatamente: {"ok": true, "diga": "pronto"}`)
		linha := map[string]any{"kind": "ping", "modelo": n, "backend": m.Backend,
			"nome_modelo": m.Modelo, "ms": time.Since(inicio).Milliseconds()}
		if err == nil {
			var eco struct {
				OK bool `json:"ok"`
			}
			if e := decodificar(r.Texto, &eco); e != nil || !eco.OK {
				err = fmt.Errorf("respondeu, mas não o JSON pedido — confira `resposta.texto` do backend %q", m.Backend)
			}
		}
		if err != nil {
			linha["ok"], linha["erro"] = false, err.Error()
			falhos = append(falhos, n)
		} else {
			linha["ok"] = true
		}
		s.linha(linha)
		if !s.json {
			fmt.Fprintf(s.texto, "  %-12s %v  %s\n", n, linha["ok"], firstNonVazio(fmt.Sprint(linha["erro"]), ""))
		}
	}
	if len(falhos) > 0 {
		return fmt.Errorf("sem resposta de: %s", strings.Join(falhos, ", "))
	}
	return nil
}
