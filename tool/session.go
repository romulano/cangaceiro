package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"cangaceiro/session"
)

// As ferramentas de sessão expõem o pacote session ao agente: shells vivos e
// interativos que guardam estado entre passos (cd/export/jobs, sub-REPLs, shells
// reversos). Todas compartilham um *session.Manager.

type SessionStart struct{ M *session.Manager }

func (t *SessionStart) Name() string { return "session_start" }
func (t *SessionStart) Description() string {
	return "Abre uma SESSÃO de shell PERSISTENTE e interativa (ao contrário do bash, que é one-shot). " +
		"Use para pós-exploração e ferramentas interativas: manter cd/export/variáveis entre passos, segurar " +
		"um shell reverso, dirigir msfconsole/mysql/evil-winrm. Dê um nome; depois use session_send/read/close. " +
		"Sem 'command' abre um bash persistente; com 'command' executa esse programa (que você dirige por session_send)."
}
func (t *SessionStart) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{
"name":{"type":"string","description":"Nome da sessão (para referir depois)."},
"command":{"type":"string","description":"Programa a abrir (ex.: 'mysql -h ALVO -u root -p', 'nc ALVO 4444'). Vazio = bash persistente."}
},"required":["name"]}`)
}
func (t *SessionStart) Run(_ context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Name    string `json:"name"`
		Command string `json:"command"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", err
	}
	s, err := t.M.Start(a.Name, a.Command)
	if err != nil {
		return "", err
	}
	// deixa o shell/programa assentar e colhe o banner inicial
	res, _ := s.Send("", true, "", 400*time.Millisecond, 3*time.Second)
	banner := strings.TrimSpace(res.Output)
	msg := fmt.Sprintf("sessão %q aberta", a.Name)
	if a.Command != "" {
		msg += " (" + a.Command + ")"
	}
	msg += ". Use session_send name=" + a.Name + " input=\"…\"."
	if banner != "" {
		msg += "\n--- saída inicial ---\n" + banner
	}
	return msg, nil
}

type SessionSend struct{ M *session.Manager }

func (t *SessionSend) Name() string { return "session_send" }
func (t *SessionSend) Description() string {
	return "Envia uma entrada para uma SESSÃO aberta (session_start) e lê a resposta. Numa sessão de shell, " +
		"devolve a saída do comando e o código de saída. Para dirigir um sub-REPL/shell reverso, use raw=true e, " +
		"se souber, 'until' (um texto que você espera na resposta, ex.: um prompt). Se nada fechar no tempo, a " +
		"sessão vai para segundo plano e você lê o resto depois com session_read."
}
func (t *SessionSend) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{
"name":{"type":"string","description":"Nome da sessão."},
"input":{"type":"string","description":"O que enviar (um comando de shell, ou entrada para o programa). Pode conter \\x03 para Ctrl-C."},
"raw":{"type":"boolean","description":"true = não usa a sentinela de fim-de-comando (para dirigir sub-REPLs/shells). Padrão false."},
"until":{"type":"string","description":"Lê até esta string aparecer na saída (ex.: um prompt esperado). Opcional."},
"timeout_seconds":{"type":"integer","description":"Tempo máximo antes de mandar para segundo plano (padrão 60)."}
},"required":["name","input"]}`)
}
func (t *SessionSend) Run(_ context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Name           string `json:"name"`
		Input          string `json:"input"`
		Raw            bool   `json:"raw"`
		Until          string `json:"until"`
		TimeoutSeconds int    `json:"timeout_seconds"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", err
	}
	s, ok := t.M.Get(a.Name)
	if !ok {
		return "", fmt.Errorf("sessão %q não existe (abra com session_start ou veja session_list)", a.Name)
	}
	input := decodeControl(a.Input)
	timeout := 60 * time.Second
	if a.TimeoutSeconds > 0 {
		timeout = time.Duration(a.TimeoutSeconds) * time.Second
	}
	res, err := s.Send(input, a.Raw, a.Until, 700*time.Millisecond, timeout)
	out := res.Output
	if res.HaveExit {
		out += fmt.Sprintf("\n[exit: %d]", res.ExitCode)
	}
	if res.Backgrounded {
		out += "\n[a sessão não devolveu o prompt no tempo — segue viva em segundo plano; use session_read name=" + a.Name + " para o resto, ou session_send input=\"\\x03\" raw=true para interromper]"
	}
	if res.Exited {
		out += "\n[a sessão terminou]"
	}
	if strings.TrimSpace(out) == "" {
		out = "(sem saída)"
	}
	if err != nil && !res.Exited {
		return out, err
	}
	return out, nil
}

type SessionRead struct{ M *session.Manager }

func (t *SessionRead) Name() string { return "session_read" }
func (t *SessionRead) Description() string {
	return "Lê a saída nova acumulada de uma SESSÃO (sem enviar nada). Use para colher o que um comando longo " +
		"em segundo plano produziu, ou o que um shell reverso cuspiu."
}
func (t *SessionRead) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{
"name":{"type":"string","description":"Nome da sessão."},
"wait_seconds":{"type":"integer","description":"Espera até N segundos por saída nova (padrão 0: lê o que já há)."}
},"required":["name"]}`)
}
func (t *SessionRead) Run(_ context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Name        string `json:"name"`
		WaitSeconds int    `json:"wait_seconds"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", err
	}
	s, ok := t.M.Get(a.Name)
	if !ok {
		return "", fmt.Errorf("sessão %q não existe", a.Name)
	}
	if a.WaitSeconds > 0 {
		// relê em modo cru por ociosidade
		res, _ := s.Send("", true, "", 500*time.Millisecond, time.Duration(a.WaitSeconds)*time.Second)
		if strings.TrimSpace(res.Output) == "" {
			return "(sem saída nova)", nil
		}
		return res.Output, nil
	}
	out := s.Read()
	if strings.TrimSpace(out) == "" {
		return "(sem saída nova)", nil
	}
	return out, nil
}

type SessionList struct{ M *session.Manager }

func (t *SessionList) Name() string { return "session_list" }
func (t *SessionList) Description() string {
	return "Lista as SESSÕES abertas (nome, comando, se é shell, se terminou, bytes pendentes de leitura)."
}
func (t *SessionList) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{}}`)
}
func (t *SessionList) Run(_ context.Context, _ json.RawMessage) (string, error) {
	list := t.M.List()
	if len(list) == 0 {
		return "(nenhuma sessão aberta)", nil
	}
	b, _ := json.Marshal(map[string]any{"count": len(list), "sessions": list})
	return string(b), nil
}

type SessionClose struct{ M *session.Manager }

func (t *SessionClose) Name() string { return "session_close" }
func (t *SessionClose) Description() string {
	return "Fecha uma SESSÃO aberta e mata seu processo. Feche o que não vai mais usar."
}
func (t *SessionClose) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"name":{"type":"string","description":"Nome da sessão."}},"required":["name"]}`)
}
func (t *SessionClose) Run(_ context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", err
	}
	if err := t.M.Close(a.Name); err != nil {
		return "", err
	}
	return fmt.Sprintf("sessão %q fechada", a.Name), nil
}

// decodeControl troca sequências de controle textuais pelos bytes reais mais
// usados ao dirigir shells: \x03 (Ctrl-C), \x04 (Ctrl-D), \t, \r, \n.
func decodeControl(s string) string {
	r := strings.NewReplacer(
		`\x03`, "\x03",
		`\x04`, "\x04",
		`\x1a`, "\x1a",
		`\t`, "\t",
		`\r`, "\r",
		`\n`, "\n",
	)
	return r.Replace(s)
}
