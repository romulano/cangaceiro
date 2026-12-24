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

	mu       sync.Mutex
	client   llm.Chatter // LLM primária da forja (perfil papel "forja", se houver)
	fallback llm.Chatter // LLM padrão (a corrente): usada se a primária recusar/falhar
	out      io.Writer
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
- NÃO faça nada destrutivo. NÃO embuta alvos fixos. O alvo vem por argumento/flag.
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
			return fmt.Sprintf("o programa %q já existe no arsenal — use program_run name=%q (não refiz).", a.Name, a.Name), nil
		}
		return "", fmt.Errorf("já existe programas/%s/ (e não é um programa da forja) — escolha outro nome; a forja nunca reescreve um diretório existente", a.Name)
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
