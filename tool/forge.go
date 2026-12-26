package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"cangaceiro/broker"
	"cangaceiro/llm"
)

type Forge struct {
	Dir       string
	CacheDir  string
	WorkDir   string
	BuildWait time.Duration
	// Broker: portão de política + auditoria para a compilação. nil = sem portão.
	Broker *broker.Broker

	mu        sync.Mutex
	client    llm.Chatter // LLM primária da forja (perfil papel "forja", se houver)
	fallback  llm.Chatter // LLM padrão (a corrente): usada se a primária recusar/falhar
	out       io.Writer
	nameLocks sync.Map // name -> *sync.Mutex: serializa forjas do MESMO nome
}

// SetContext liga a forja à LLM primária e à de reserva. primary é a LLM
// dedicada da forja (perfil com papel "forja"); fallback é a LLM corrente da
// missão, acionada se a primária recusar ou falhar. Quando não há LLM dedicada,
// os dois chegam iguais (a corrente) e não há troca.
func (f *Forge) SetContext(primary, fallback llm.Chatter, out io.Writer) {
	f.mu.Lock()
	f.client = primary
	f.fallback = fallback
	f.out = out
	f.mu.Unlock()
}

func (f *Forge) ctxVals() (llm.Chatter, llm.Chatter, io.Writer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.client, f.fallback, f.out
}

// lockName serializa forjas do MESMO nome: a checagem de existência do diretório
// e a limpeza (RemoveAll em falha) formam um TOCTOU — dois workers forjando o
// mesmo nome ao mesmo tempo podiam, um, apagar o diretório que o outro usava.
func (f *Forge) lockName(name string) func() {
	v, _ := f.nameLocks.LoadOrStore(name, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func (f *Forge) Name() string { return "forge_program" }
func (f *Forge) Description() string {
	return "FORJA: cria um programa novo em Go (biblioteca padrão apenas) quando o arsenal não tem a " +
		"ferramenta de que você precisa. Descreva o propósito e o comportamento; a forja escreve, compila e " +
		"deixa pronto para rodar com program_run (e salvo em programas/ para reuso). Veja programs_list antes."
}
func (f *Forge) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{
"name":{"type":"string","description":"Nome curto da ferramenta (slug: minúsculas, dígitos, -, _). Vira o diretório e o binário."},
"purpose":{"type":"string","description":"O que a ferramenta faz, em uma frase."},
"details":{"type":"string","description":"Comportamento esperado: entradas, flags, o que imprime, como mede sucesso. Quanto mais concreto, melhor."}
},"required":["name","purpose"]}`)
}

const forgeSystem = `Você é a FORJA do Cangaceiro: gera ferramentas de pentest em Go para uso AUTORIZADO.

Produza UM programa de linha de comando completo, em Go, seguindo EXATAMENTE estas regras:
- SÓ biblioteca padrão. ZERO dependência externa (nada de go get; nenhum import fora do std).
- package main, em um único módulo. Compila com "go build" (Go 1.23) sem rede.
- Implemente -h/--help úteis (use o pacote flag; descreva cada flag e dê um exemplo em flag.Usage).
- Implemente a flag -json: quando ligada, imprime NDJSON (um objeto JSON por linha) com os eventos/resultados;
  sem ela, saída humana legível. Essa é a convenção do arsenal (o painel e o motor leem o -json).
- Saia com código !=0 em erro de uso; trate timeouts e concorrência onde fizer sentido.
- NÃO faça nada destrutivo. NÃO embuta NADA de um alvo específico: host, domínio, URL,
  IP de rede privada, credencial, cookie, caminho ou nome de produto de UM alvo não entram
  no código nem como DEFAULT de flag. O alvo e as credenciais vêm SEMPRE por argumento/flag.
  Default de flag só quando for genérico (porta padrão do protocolo, 127.0.0.1/loopback,
  região padrão de nuvem, timeout, endpoint canônico como 169.254.169.254). A ferramenta
  tem que servir para QUALQUER alvo, não para um laboratório.
- Robusto e direto; comentários só onde agregam.

Entregue SEMPRE chamando a ferramenta emit_files com:
- files: a lista de arquivos (caminhos RELATIVOS, sem "/" inicial nem ".."). Inclua OBRIGATORIAMENTE:
    main.go        — o programa
    README.md      — instruções de uso (o que faz, flags, exemplos, formato do -json)
  Pode incluir go.mod (module <nome>; go 1.23) e outros .go se precisar separar.
- usage: UMA linha de exemplo de invocação (ex.: "alvo.exemplo -port 8080 -json").
Não responda em texto livre: só a chamada de emit_files.`

var emitFilesSpec = llm.Tool{
	Type: "function",
	Function: llm.FunctionDef{
		Name:        "emit_files",
		Description: "Entrega os arquivos do programa gerado (main.go e README.md obrigatórios).",
		Parameters: json.RawMessage(`{"type":"object","properties":{
"files":{"type":"array","description":"Arquivos a gravar (caminho relativo + conteúdo).","items":{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}},"required":["path","content"]}},
"usage":{"type":"string","description":"Uma linha de exemplo de uso."}
},"required":["files"]}`),
	},
}

type forgeFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}
type forgeOut struct {
	Files []forgeFile `json:"files"`
	Usage string      `json:"usage"`
}

func (f *Forge) say(format string, a ...any) {
	_, _, out := f.ctxVals()
	if out == nil {
		return
	}
	msg := strings.TrimRight(fmt.Sprintf(format, a...), "\n")
	msg = strings.ReplaceAll(msg, "\n", " ⏎ ")
	fmt.Fprintf(out, "\033[36m[forja]\033[0m %s\n", msg)
}

// ForjaIgnorada sinaliza que a forja NÃO criou nada: ou o pedido foi recusado
// (já existe no arsenal uma ferramenta equivalente), ou um programa com esse
// nome já existe. O worker DEVE ler a mensagem — ela traz o comando pronto para
// usar o que já existe — mas NENHUMA obrigação de "usar o programa forjado"
// (REGRA RÍGIDA) pode ser criada, pois nada foi forjado. É um resultado
// informativo, não um erro de execução.
type ForjaIgnorada struct{ Msg string }

func (e *ForjaIgnorada) Error() string { return e.Msg }

func (f *Forge) Run(ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Name    string `json:"name"`
		Purpose string `json:"purpose"`
		Details string `json:"details"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("argumentos inválidos: %w", err)
	}
	a.Name = strings.TrimSpace(strings.ToLower(a.Name))
	if !SafeToolName(a.Name) {
		return "", fmt.Errorf("nome inválido: use um slug (minúsculas, dígitos, -, _)")
	}
	defer f.lockName(a.Name)()
	if strings.TrimSpace(a.Purpose) == "" {
		return "", fmt.Errorf("descreva o propósito (purpose)")
	}
	client, fallback, _ := f.ctxVals()
	if client == nil {
		client = fallback
	}
	if client == nil {
		return "", fmt.Errorf("forja indisponível: nenhum LLM configurado para a tarefa")
	}
	if _, _, err := CompiladorGo(); err != nil {
		f.say("✗ %v — não dá para forjar %q", err, a.Name)
		return "", fmt.Errorf("forja indisponível: %w. Enquanto isso, use http_request/bash e os programas já prontos (programs_list)", err)
	}
	toolDir := filepath.Join(f.Dir, a.Name)
	if f.Broker != nil {
		dir, err := f.Broker.CompileProgramDir(a.Name)
		if err != nil {
			f.say("✗ portão recusou a compilação de %q: %v", a.Name, err)
			return "", err
		}
		toolDir = dir
	}
	if _, err := os.Stat(toolDir); err == nil {
		if _, err := os.Stat(filepath.Join(toolDir, "main.go")); err == nil {
			return "", &ForjaIgnorada{Msg: fmt.Sprintf("o programa %q já existe no arsenal — NÃO refiz. Para usá-lo: rode `program_run name=%q args=\"-h\"` para ver as flags e então rode com os argumentos do teste.", a.Name, a.Name)}
		}
		return "", fmt.Errorf("já existe programas/%s/ (e não é um programa da forja) — escolha outro nome; a forja nunca reescreve um diretório existente", a.Name)
	}
	// Regra 4.1/4.2 — antes de forjar, valida se já existe no arsenal um programa
	// equivalente e se o pedido se justifica como ferramenta. Recusa informativa
	// (não compila nada) quando o veredito é negativo.
	if ok, motivo := f.preValidaPedido(ctx, client, a.Name, a.Purpose, a.Details); !ok {
		f.say("✗ %s", motivo)
		return "", &ForjaIgnorada{Msg: motivo}
	}
	success, dirCreated := false, false
	defer func() {
		if dirCreated && !success {
			os.RemoveAll(toolDir)
		}
	}()

	f.say("▶ forjando %q: %s", a.Name, a.Purpose)

	wait := f.BuildWait
	if wait <= 0 {
		wait = 4 * time.Minute
	}

	userSpec := fmt.Sprintf("Nome da ferramenta: %s\nPropósito: %s\n", a.Name, a.Purpose)
	if strings.TrimSpace(a.Details) != "" {
		userSpec += "Detalhes/comportamento esperado:\n" + a.Details + "\n"
	}
	userSpec += "\nGere os arquivos agora via emit_files (main.go e README.md obrigatórios; só biblioteca padrão)."

	msgs := []llm.Message{
		{Role: "system", Content: forgeSystem},
		{Role: "user", Content: userSpec},
	}

	const maxAttempts = 3
	// Uma vez começada, a forja FINALIZA mesmo que a missão pare (teto de tempo
	// atingido ou cancelamento): usamos um contexto PRÓPRIO, desacoplado do
	// cancelamento da missão, para não deixar um programa pela metade no arsenal.
	// Tem teto próprio (geração + até maxAttempts compilações) para nunca rodar
	// sem fim; como o processo do servidor segue vivo após a missão, o goroutine
	// da forja conclui e grava o programa em programas/<nome>/.
	fctx, fcancel := context.WithTimeout(context.WithoutCancel(ctx), wait*maxAttempts+5*time.Minute)
	defer fcancel()
	var lastBuildLog string
	usandoFallback := false
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if fctx.Err() != nil {
			return "", fctx.Err()
		}
		if attempt == 1 {
			f.say("gerando código com a LLM…")
		} else {
			f.say("corrigindo e recompilando (tentativa %d/%d)…", attempt, maxAttempts)
		}
		out, err := f.generate(fctx, client, msgs)
		if err != nil && !usandoFallback && fallback != nil && fallback != client {
			// A LLM dedicada da forja recusou ou falhou: cai para a LLM padrão
			// (a corrente da missão) e tenta de novo, sem gastar uma tentativa de
			// compilação à toa.
			f.say("a LLM da forja recusou/falhou (%v) — recorrendo à LLM padrão", err)
			client = fallback
			usandoFallback = true
			out, err = f.generate(fctx, client, msgs)
		}
		if err != nil {
			return "", fmt.Errorf("a LLM não gerou os arquivos: %w", err)
		}
		files, perr := sanitizeFiles(out.Files, a.Name, a.Purpose, out.Usage)
		if perr != nil {
			msgs = append(msgs,
				llm.Message{Role: "user", Content: "A entrega não serviu: " + perr.Error() + ". Reenvie via emit_files com main.go e README.md."})
			continue
		}
		// Regra 4.3 + generalidade — antes de gravar e compilar (4.4), confere que o
		// README bate com o código e que nada de um alvo específico (host, URL, IP
		// privado, credencial, produto de lab) ficou embutido ou como default de flag.
		// Reprovou: pede correção e gasta uma rodada de geração, não de compilação.
		if ok, motivo := f.validaSaida(fctx, client, files); !ok {
			f.say("✗ revisão reprovou: %s — pedindo correção", motivo)
			msgs = append(msgs,
				llm.Message{Role: "assistant", Content: "(arquivos enviados)"},
				llm.Message{Role: "user", Content: "A revisão REPROVOU a entrega: " + motivo + " Corrija e reenvie TODOS os arquivos via emit_files. Deixe tudo GENÉRICO: nenhum host, URL, IP de rede privada, credencial ou produto de um alvo específico no código ou como default de flag — o alvo vem por flag/argumento; default só se for genérico (porta padrão, 127.0.0.1, região padrão). E o README tem que descrever fielmente o que o código faz."})
			continue
		}
		dirCreated = true
		if err := writeFiles(toolDir, files); err != nil {
			return "", fmt.Errorf("não gravei os arquivos de %q: %w", a.Name, err)
		}
		f.say("escrevi programas/%s/ (%s); compilando… (normalmente ~10–40s; na 1ª vez o container baixa o cache do toolchain)", a.Name, fileNames(files))

		start := time.Now()
		log, berr := f.buildWithProgress(fctx, toolDir, a.Name, wait)
		lastBuildLog = log
		if berr == nil {
			f.say("✓ %s compilado em %ds — pronto. Rode com program_run name=%s", a.Name, int(time.Since(start).Seconds()), a.Name)
			usage := strings.TrimSpace(out.Usage)
			res := fmt.Sprintf("programa %q criado e COMPILADO em programas/%s/ (reutilizável). Para rodar: program_run name=%q args=\"...\".", a.Name, a.Name, a.Name)
			if usage != "" {
				res += fmt.Sprintf("\nExemplo de uso: %s %s", a.Name, usage)
			}
			res += "\nConsulte o -h do programa (program_run name=" + a.Name + " args=\"-h\") para as flags."
			success = true
			if f.Broker != nil {
				f.Broker.Record("forge_build", toolDir, true, "")
			}
			return res, nil
		}
		errTail := tailLines(log, 40)
		f.say("✗ erro de compilação: %s", firstErrLine(log))
		msgs = append(msgs, llm.Message{Role: "assistant", Content: "(arquivos enviados)"},
			llm.Message{Role: "user", Content: "A compilação falhou. Corrija os erros abaixo e reenvie TODOS os arquivos via emit_files (só biblioteca padrão):\n\n" + errTail})
	}

	f.say("✗ desisti de %q após %d tentativas de compilação", a.Name, maxAttempts)
	return "", fmt.Errorf("não consegui forjar %q: não compilou após %d tentativas. Último erro:\n%s", a.Name, maxAttempts, tailLines(lastBuildLog, 20))
}

const preValidaSystem = `Você é o revisor de pedidos da FORJA do Cangaceiro (pentest AUTORIZADO). Antes de gastar tempo gerando e compilando, decida se vale a pena forjar a ferramenta pedida.
Você recebe o ARSENAL ATUAL (as ferramentas que já existem, com o propósito de cada uma) e o PEDIDO.
RECUSE (forjar=false) quando:
- JÁ EXISTE no arsenal uma ferramenta que faz essencialmente o mesmo trabalho (indique qual no campo "ja_existe"); ou
- o pedido não é uma ferramenta de pentest reutilizável: é um passo pontual que http_request/bash já resolvem, é vago demais para virar um programa, ou só serviria para UM alvo específico.
APROVE (forjar=true) quando for uma capacidade NOVA e GENÉRICA que o arsenal ainda não cobre.
Na dúvida, aprove.
Responda SOMENTE com um objeto JSON, sem texto em volta:
{"forjar": <bool>, "ja_existe": "<nome da ferramenta equivalente, ou vazio>", "motivo": "<uma frase>"}`

const revisaoSystem = `Você revisa a saída da FORJA do Cangaceiro (pentest AUTORIZADO): o main.go e o README.md de um programa recém-gerado. Decida DUAS coisas.
1) coerente: o README descreve fielmente o que o código faz (flags/subcomandos reais, comportamento, formato de saída)? Só reprove por CONTRADIÇÃO CLARA; diferença de estilo ou detalhe a menos não conta.
2) generico: o programa serve para QUALQUER alvo, sem nada de um alvo/engajamento específico embutido? Reprove (generico=false) se houver, cravado no código OU como DEFAULT de flag: host, domínio, URL, IP de rede privada, credencial/senha/cookie/token, caminho específico de uma aplicação, ou o nome de um produto/lab usado como alvo fixo. São ACEITÁVEIS como default genérico: porta padrão de um protocolo, 127.0.0.1/loopback, região padrão de nuvem, timeouts, wordlists genéricas e endpoints canônicos (ex.: 169.254.169.254 do IMDS). O alvo real e as credenciais devem vir SEMPRE por flag/argumento.
Responda SOMENTE com um objeto JSON, sem texto em volta:
{"coerente": <bool>, "generico": <bool>, "motivo": "<uma frase; se reprovar, diga exatamente o que corrigir>"}`

// preValidaPedido roda ANTES de qualquer geração (regra 4.1/4.2): pergunta à LLM se
// o arsenal atual já tem uma ferramenta equivalente ao pedido e se o pedido se
// justifica como ferramenta reutilizável. Retorna (false, motivo) para recusar sem
// compilar nada. Em dúvida ou erro, deixa passar (fail-open): a forja não deve
// travar por causa do revisor.
func (f *Forge) preValidaPedido(ctx context.Context, client llm.Chatter, name, purpose, details string) (bool, string) {
	var sb strings.Builder
	for _, p := range ListArsenal(f.Dir) {
		if p.Name == name {
			continue
		}
		sb.WriteString("- ")
		sb.WriteString(p.Name)
		if p.Purpose != "" {
			sb.WriteString(": ")
			sb.WriteString(p.Purpose)
		}
		sb.WriteString("\n")
	}
	ped := fmt.Sprintf("Nome: %s\nPropósito: %s\n", name, purpose)
	if strings.TrimSpace(details) != "" {
		ped += "Detalhes: " + details + "\n"
	}
	msgs := []llm.Message{
		{Role: "system", Content: preValidaSystem},
		{Role: "user", Content: "ARSENAL ATUAL (nome: propósito):\n" + sb.String() + "\nPEDIDO:\n" + ped},
	}
	cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	msg, _, err := client.Chat(cctx, msgs, nil)
	if err != nil {
		f.say("aviso: não consegui pré-validar o pedido (%v) — seguindo", err)
		return true, ""
	}
	var v struct {
		Forjar bool   `json:"forjar"`
		Existe string `json:"ja_existe"`
		Motivo string `json:"motivo"`
	}
	if !extractJSONInto(msg.Content, &v) {
		return true, ""
	}
	if v.Forjar {
		return true, ""
	}
	motivo := strings.TrimSpace(v.Motivo)
	if je := strings.TrimSpace(v.Existe); je != "" {
		return false, fmt.Sprintf("não forjei %q: o arsenal JÁ TEM %q para isso — NÃO precisa forjar. Use o que já existe: rode `program_run name=%q args=\"-h\"` para ver as flags e então rode-o com os argumentos do teste. %s", name, je, je, motivo)
	}
	if motivo == "" {
		motivo = "o pedido não se justifica como ferramenta reutilizável (um passo pontual resolve com http_request/bash)."
	}
	return false, fmt.Sprintf("não forjei %q: %s", name, motivo)
}

// validaSaida roda DEPOIS de gerar e ANTES de gravar/compilar (regra 4.3 +
// generalidade): confere que o README bate com o código e que nada de um alvo
// específico ficou embutido no código ou como default de flag. Retorna
// (false, motivo) para pedir correção. Fail-open em erro.
func (f *Forge) validaSaida(ctx context.Context, client llm.Chatter, files []forgeFile) (bool, string) {
	mainGo := pickFile(files, "main.go")
	if strings.TrimSpace(mainGo) == "" {
		return true, ""
	}
	readme := pickFile(files, "README.md")
	if len(mainGo) > 24000 {
		mainGo = mainGo[:24000] + "\n…(truncado)"
	}
	if len(readme) > 10000 {
		readme = readme[:10000] + "\n…(truncado)"
	}
	msgs := []llm.Message{
		{Role: "system", Content: revisaoSystem},
		{Role: "user", Content: "main.go:\n```go\n" + mainGo + "\n```\n\nREADME.md:\n```md\n" + readme + "\n```"},
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	msg, _, err := client.Chat(cctx, msgs, nil)
	if err != nil {
		f.say("aviso: não revisei a saída (%v) — seguindo", err)
		return true, ""
	}
	var v struct {
		Coerente bool   `json:"coerente"`
		Generico bool   `json:"generico"`
		Motivo   string `json:"motivo"`
	}
	if !extractJSONInto(msg.Content, &v) {
		return true, ""
	}
	if v.Coerente && v.Generico {
		return true, ""
	}
	m := strings.TrimSpace(v.Motivo)
	if m == "" {
		m = "o README não bate com o código, ou há algo específico de um alvo embutido."
	}
	return false, m
}

func pickFile(files []forgeFile, name string) string {
	for _, ff := range files {
		if ff.Path == name {
			return ff.Content
		}
	}
	return ""
}

// extractJSONInto acha o primeiro objeto JSON {...} no texto e o decodifica em v.
// Tolera cercas de código e texto em volta (nem todo modelo respeita "só JSON").
func extractJSONInto(s string, v any) bool {
	i := strings.IndexByte(s, '{')
	j := strings.LastIndexByte(s, '}')
	if i < 0 || j <= i {
		return false
	}
	return json.Unmarshal([]byte(s[i:j+1]), v) == nil
}

func (f *Forge) buildWithProgress(ctx context.Context, toolDir, name string, wait time.Duration) (string, error) {
	type res struct {
		log string
		err error
	}
	ch := make(chan res, 1)
	start := time.Now()
	go func() { l, e := BuildProgram(ctx, toolDir, name, f.CacheDir, wait); ch <- res{l, e} }()
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case r := <-ch:
			return r.log, r.err
		case <-tick.C:
			f.say("⏳ ainda compilando %q… %ds decorridos (teto %s)", name, int(time.Since(start).Seconds()), wait)
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
}

func (f *Forge) generate(ctx context.Context, client llm.Chatter, msgs []llm.Message) (forgeOut, error) {
	msg, _, err := client.Chat(ctx, msgs, []llm.Tool{emitFilesSpec})
	if err != nil {
		return forgeOut{}, err
	}
	calls := msg.ToolCalls
	if len(calls) == 0 {
		calls = llm.ExtractToolCalls(msg.Content)
	}
	for _, tc := range calls {
		if tc.Function.Name != "emit_files" {
			continue
		}
		var out forgeOut
		if err := json.Unmarshal([]byte(tc.Function.Arguments), &out); err != nil {
			return forgeOut{}, fmt.Errorf("emit_files ilegível: %w", err)
		}
		return out, nil
	}
	return forgeOut{}, fmt.Errorf("a LLM não chamou emit_files")
}

func sanitizeFiles(in []forgeFile, name, purpose, usage string) ([]forgeFile, error) {
	var out []forgeFile
	hasMain, hasReadme := false, false
	for _, ff := range in {
		p := strings.TrimSpace(ff.Path)
		p = strings.TrimPrefix(p, "./")
		if p == "" || strings.HasPrefix(p, "/") || strings.Contains(p, "..") {
			return nil, fmt.Errorf("caminho inválido: %q", ff.Path)
		}
		clean := filepath.Clean(p)
		if strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
			return nil, fmt.Errorf("caminho fora do diretório: %q", ff.Path)
		}
		if clean == "main.go" {
			hasMain = true
		}
		if clean == "README.md" {
			hasReadme = true
		}
		out = append(out, forgeFile{Path: clean, Content: ff.Content})
	}
	if !hasMain {
		return nil, fmt.Errorf("faltou main.go")
	}
	if !hasReadme {
		out = append(out, forgeFile{Path: "README.md", Content: stubReadme(name, purpose, usage)})
	}
	return out, nil
}

func stubReadme(name, purpose, usage string) string {
	s := fmt.Sprintf("# %s — %s\n\nFerramenta forjada pelo Cangaceiro (Go, biblioteca padrão).\n\n", name, purpose)
	s += "## Uso\n\n```\n" + name
	if strings.TrimSpace(usage) != "" {
		s += " " + strings.TrimSpace(usage)
	}
	s += "\n```\n\nUse `-h` para as flags e `-json` para saída NDJSON.\n"
	return s
}

func writeFiles(dir string, files []forgeFile) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, ff := range files {
		full := filepath.Join(dir, ff.Path)
		if sub := filepath.Dir(full); sub != dir {
			os.MkdirAll(sub, 0o755)
		}
		if err := os.WriteFile(full, []byte(ff.Content), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func fileNames(files []forgeFile) string {
	var n []string
	for _, ff := range files {
		n = append(n, ff.Path)
	}
	return strings.Join(n, ", ")
}

func tailLines(s string, n int) string {
	s = strings.TrimRight(s, "\n")
	if s == "" {
		return "(sem saída)"
	}
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

func firstErrLine(log string) string {
	for _, l := range strings.Split(log, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if strings.Contains(l, ".go:") || strings.Contains(strings.ToLower(l), "error") {
			if len(l) > 140 {
				l = l[:139] + "…"
			}
			return l
		}
	}
	t := tailLines(log, 1)
	if len(t) > 140 {
		t = t[:139] + "…"
	}
	return t
}
