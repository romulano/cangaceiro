package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Namespaces e ações WS-Management / MS-WSMV usados pelo ciclo de vida do shell remoto.
const (
	nsEnv   = "http://www.w3.org/2003/05/soap-envelope"
	nsAddr  = "http://schemas.xmlsoap.org/ws/2004/08/addressing"
	nsWsman = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
	nsShell = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"

	rcCmd = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd"

	actCreate  = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create"
	actDelete  = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete"
	actCommand = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command"
	actReceive = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive"
	actSignal  = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Signal"

	sigTerminate = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/signal/terminate"
)

type winrmClient struct {
	h          *httpConn
	toURL      string        // http(s)://host:port/wsman — vai em a:To
	shellID    string        // preenchido por openShell
	opTimeout  int           // OperationTimeout do servidor, em segundos
	cmdTimeout time.Duration // teto de relógio do loop de Receive por comando
}

// uuid gera um UUID v4 para o cabeçalho a:MessageID.
func uuid() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// xmlEsc escapa texto para ser colocado com segurança num nó/atributo XML.
func xmlEsc(s string) string {
	var b bytes.Buffer
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

// psEncode monta o valor do -EncodedCommand do PowerShell: base64(UTF-16LE(cmd)).
func psEncode(cmd string) string {
	return base64.StdEncoding.EncodeToString(utf16le(cmd))
}

// ---- parser XML tolerante a namespace (casa pelo nome local do elemento) ----

type xelem struct {
	attr map[string]string
	text string
}

// findElems devolve todos os elementos cujo nome local é `local`, com seus
// atributos (por nome local) e o texto imediato (chardata de profundidade 1).
func findElems(data []byte, local string) []xelem {
	var out []xelem
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != local {
			continue
		}
		e := xelem{attr: map[string]string{}}
		for _, a := range se.Attr {
			e.attr[a.Name.Local] = a.Value
		}
		var sb strings.Builder
		depth := 1
		for depth > 0 {
			t, err := dec.Token()
			if err != nil {
				break
			}
			switch tt := t.(type) {
			case xml.CharData:
				if depth == 1 {
					sb.Write(tt)
				}
			case xml.StartElement:
				depth++
			case xml.EndElement:
				depth--
			}
		}
		e.text = sb.String()
		out = append(out, e)
	}
	return out
}

func firstElem(data []byte, local string) *xelem {
	es := findElems(data, local)
	if len(es) == 0 {
		return nil
	}
	return &es[0]
}

func firstElemText(data []byte, local string) string {
	if e := firstElem(data, local); e != nil {
		return strings.TrimSpace(e.text)
	}
	return ""
}

// selectorValue extrai o texto de um <w:Selector Name="..."> (ex.: o ShellId).
func selectorValue(data []byte, name string) string {
	for _, e := range findElems(data, "Selector") {
		if e.attr["Name"] == name {
			return strings.TrimSpace(e.text)
		}
	}
	return ""
}

// ---- envelopes SOAP ----

func (w *winrmClient) envelope(action, shellID, optionSet, body string) []byte {
	sel := ""
	if shellID != "" {
		sel = fmt.Sprintf(`<w:SelectorSet><w:Selector Name="ShellId">%s</w:Selector></w:SelectorSet>`, xmlEsc(shellID))
	}
	env := `<?xml version="1.0" encoding="UTF-8"?>` +
		fmt.Sprintf(`<s:Envelope xmlns:s="%s" xmlns:a="%s" xmlns:w="%s" xmlns:rsp="%s" xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd">`, nsEnv, nsAddr, nsWsman, nsShell) +
		`<s:Header>` +
		fmt.Sprintf(`<a:To>%s</a:To>`, xmlEsc(w.toURL)) +
		fmt.Sprintf(`<w:ResourceURI s:mustUnderstand="true">%s</w:ResourceURI>`, rcCmd) +
		`<a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>` +
		fmt.Sprintf(`<a:Action s:mustUnderstand="true">%s</a:Action>`, action) +
		`<w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize>` +
		fmt.Sprintf(`<a:MessageID>uuid:%s</a:MessageID>`, uuid()) +
		`<w:Locale xml:lang="en-US" s:mustUnderstand="false"/>` +
		`<p:DataLocale xml:lang="en-US" s:mustUnderstand="false"/>` +
		fmt.Sprintf(`<w:OperationTimeout>PT%dS</w:OperationTimeout>`, w.opTimeout) +
		sel + optionSet +
		`</s:Header>` +
		fmt.Sprintf(`<s:Body>%s</s:Body>`, body) +
		`</s:Envelope>`
	return []byte(env)
}

// soapError transforma uma resposta de erro (fault SOAP ou HTTP cru) em erro legível.
func (w *winrmClient) soapError(status int, body []byte, ctx string) error {
	reason := strings.TrimSpace(firstElemText(body, "Text"))
	if reason == "" {
		reason = strings.TrimSpace(firstElemText(body, "Reason"))
	}
	if detail := strings.TrimSpace(firstElemText(body, "Message")); detail != "" {
		if reason == "" {
			reason = detail
		} else if !strings.Contains(reason, detail) {
			reason += " — " + detail
		}
	}
	if reason == "" {
		b := strings.TrimSpace(string(body))
		if len(b) > 300 {
			b = b[:300] + "…"
		}
		reason = b
	}
	return fmt.Errorf("%s: HTTP %d: %s", ctx, status, reason)
}

func isOperationTimeout(body []byte) bool {
	s := string(body)
	return strings.Contains(s, "TimedOut") || strings.Contains(s, "2150858793")
}

// openShell cria o shell cmd remoto e guarda o ShellId.
func (w *winrmClient) openShell() error {
	body := `<rsp:Shell><rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams></rsp:Shell>`
	opt := `<w:OptionSet><w:Option Name="WINRS_NOPROFILE">FALSE</w:Option><w:Option Name="WINRS_CODEPAGE">65001</w:Option></w:OptionSet>`
	st, rb, err := w.h.post(w.envelope(actCreate, "", opt, body))
	if err != nil {
		return err
	}
	if st != 200 {
		return w.soapError(st, rb, "criar shell")
	}
	id := firstElemText(rb, "ShellId")
	if id == "" {
		id = selectorValue(rb, "ShellId")
	}
	if id == "" {
		return fmt.Errorf("resposta de criação de shell sem ShellId")
	}
	w.shellID = id
	return nil
}

// runCommand dispara um comando no shell e devolve o CommandId.
// skipCmdShell=true roda o executável direto (ex.: powershell.exe); false usa cmd.exe.
func (w *winrmClient) runCommand(command string, args []string, skipCmdShell bool) (string, error) {
	var ab strings.Builder
	ab.WriteString(`<rsp:CommandLine><rsp:Command>`)
	ab.WriteString(xmlEsc(command))
	ab.WriteString(`</rsp:Command>`)
	for _, a := range args {
		ab.WriteString(`<rsp:Arguments>`)
		ab.WriteString(xmlEsc(a))
		ab.WriteString(`</rsp:Arguments>`)
	}
	ab.WriteString(`</rsp:CommandLine>`)

	skip := "FALSE"
	if skipCmdShell {
		skip = "TRUE"
	}
	opt := fmt.Sprintf(`<w:OptionSet><w:Option Name="WINRS_CONSOLEMODE_STDIN">TRUE</w:Option><w:Option Name="WINRS_SKIP_CMD_SHELL">%s</w:Option></w:OptionSet>`, skip)

	st, rb, err := w.h.post(w.envelope(actCommand, w.shellID, opt, ab.String()))
	if err != nil {
		return "", err
	}
	if st != 200 {
		return "", w.soapError(st, rb, "enviar comando")
	}
	cid := firstElemText(rb, "CommandId")
	if cid == "" {
		return "", fmt.Errorf("resposta de comando sem CommandId")
	}
	return cid, nil
}

// receiveOutput faz o loop de Receive até o comando terminar, acumulando stdout/stderr.
func (w *winrmClient) receiveOutput(commandID string) (stdout, stderr []byte, exit int, err error) {
	exit = -1
	deadline := time.Now().Add(w.cmdTimeout)
	body := fmt.Sprintf(`<rsp:Receive><rsp:DesiredStream CommandId="%s">stdout stderr</rsp:DesiredStream></rsp:Receive>`, xmlEsc(commandID))
	for time.Now().Before(deadline) {
		st, rb, e := w.h.post(w.envelope(actReceive, w.shellID, "", body))
		if e != nil {
			return stdout, stderr, exit, e
		}
		if st != 200 {
			if isOperationTimeout(rb) {
				continue // nada ainda; o servidor devolveu o timeout de operação
			}
			return stdout, stderr, exit, w.soapError(st, rb, "receber saída")
		}
		for _, s := range findElems(rb, "Stream") {
			txt := strings.TrimSpace(s.text)
			if txt == "" {
				continue
			}
			dat, derr := base64.StdEncoding.DecodeString(txt)
			if derr != nil {
				continue
			}
			if s.attr["Name"] == "stderr" {
				stderr = append(stderr, dat...)
			} else {
				stdout = append(stdout, dat...)
			}
		}
		if cs := firstElem(rb, "CommandState"); cs != nil && strings.HasSuffix(cs.attr["State"], "/Done") {
			if ec := firstElemText(rb, "ExitCode"); ec != "" {
				if n, convErr := strconv.Atoi(ec); convErr == nil {
					exit = n
				}
			}
			return stdout, stderr, exit, nil
		}
	}
	return stdout, stderr, exit, fmt.Errorf("comando não terminou dentro de %s", w.cmdTimeout)
}

// signalTerminate pede o encerramento de um comando em execução (best-effort).
func (w *winrmClient) signalTerminate(commandID string) error {
	body := fmt.Sprintf(`<rsp:Signal CommandId="%s"><rsp:Code>%s</rsp:Code></rsp:Signal>`, xmlEsc(commandID), sigTerminate)
	st, rb, err := w.h.post(w.envelope(actSignal, w.shellID, "", body))
	if err != nil {
		return err
	}
	if st != 200 {
		return w.soapError(st, rb, "sinalizar término")
	}
	return nil
}

// deleteShell libera o shell remoto (best-effort).
func (w *winrmClient) deleteShell() error {
	if w.shellID == "" {
		return nil
	}
	st, rb, err := w.h.post(w.envelope(actDelete, w.shellID, "", ""))
	if err != nil {
		return err
	}
	if st != 200 {
		return w.soapError(st, rb, "apagar shell")
	}
	return nil
}
