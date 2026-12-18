package tool

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// As ferramentas de e-mail falam com o serviço separado em email/ (cangaceiro-email)
// por HTTP/JSON — protocolo determinístico, sem LLM no meio. O serviço lê a caixa
// Hotmail/Outlook via Microsoft Graph e devolve o e-mail de cadastro já com o
// código/link extraído.
//
// Essas ferramentas NÃO são tratadas como ferramentas de rede pelo portão (falam
// com o localhost do serviço, não com o alvo) e por isso usam um cliente HTTP
// direto, sem passar pelo proxy de interceptação do alvo. Isso também mantém o
// e-mail real do operador fora do tráfego gravado contra o alvo.

type emailClient struct {
	BaseURL string
	Token   string
}

func (c emailClient) httpClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Proxy: nil}, // sempre direto ao serviço local
	}
}

func (c emailClient) do(ctx context.Context, method, path string, body any, timeout time.Duration) ([]byte, int, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		rdr = bytes.NewReader(b)
	}
	base := strings.TrimRight(c.BaseURL, "/")
	req, err := http.NewRequestWithContext(ctx, method, base+path, rdr)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("X-Email-Token", c.Token)
	}
	resp, err := c.httpClient(timeout).Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("serviço de e-mail inacessível em %s: %w", base, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return data, resp.StatusCode, nil
}

// formas do JSON devolvido pelo serviço
type emailMensagem struct {
	De         string `json:"de"`
	DeNome     string `json:"de_nome"`
	Assunto    string `json:"assunto"`
	RecebidoEm string `json:"recebido_em"`
	Preview    string `json:"preview"`
	Corpo      string `json:"corpo"`
	WebLink    string `json:"weblink"`
}

type emailResultado struct {
	Achou        bool           `json:"achou"`
	Valor        string         `json:"valor"`
	TipoExtraido string         `json:"tipo_extraido"`
	Mensagem     *emailMensagem `json:"mensagem"`
	EsperouSeg   int            `json:"esperou_seg"`
	Erro         string         `json:"erro"`
}

func truncaCorpo(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "\n…(truncado)"
}

func (m *emailMensagem) formata() string {
	var b strings.Builder
	rem := m.De
	if m.DeNome != "" {
		rem = m.DeNome + " <" + m.De + ">"
	}
	fmt.Fprintf(&b, "de: %s\nassunto: %s\nrecebido: %s\n", rem, m.Assunto, m.RecebidoEm)
	return b.String()
}

// ---- email_caixa ----

type EmailCaixa struct {
	BaseURL string
	Token   string
}

func (t *EmailCaixa) Name() string { return "email_caixa" }
func (t *EmailCaixa) Description() string {
	return "Mostra o endereço de e-mail (Hotmail/Outlook) disponível para CADASTROS e se a caixa está " +
		"autenticada. Use ANTES de se cadastrar num programa de bug bounty para saber qual e-mail digitar " +
		"no formulário. Depois use email_aguardar para pegar o link/código de verificação que chegar."
}
func (t *EmailCaixa) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{}}`)
}
func (t *EmailCaixa) Run(ctx context.Context, _ json.RawMessage) (string, error) {
	c := emailClient{BaseURL: t.BaseURL, Token: t.Token}
	data, code, err := c.do(ctx, http.MethodGet, "/status", nil, 20*time.Second)
	if err != nil {
		return "", err
	}
	if code != http.StatusOK {
		return "", fmt.Errorf("serviço de e-mail HTTP %d: %s", code, string(data))
	}
	var st struct {
		Autenticado bool   `json:"autenticado"`
		Conta       string `json:"conta"`
		ExpiraEm    string `json:"expira_em"`
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return "", err
	}
	if !st.Autenticado || st.Conta == "" {
		return "a caixa de e-mail está SEM sessão (ninguém autorizou a conta ainda). " +
			"Peça ao operador para rodar `emailservice login`. Não dá para cadastrar sem isso.", nil
	}
	return fmt.Sprintf("caixa autenticada: %s\nUse ESTE endereço nos formulários de cadastro. "+
		"Depois chame email_aguardar para capturar o link/código de verificação.", st.Conta), nil
}

// ---- email_aguardar ----

type EmailAguardar struct {
	BaseURL string
	Token   string
}

func (t *EmailAguardar) Name() string { return "email_aguardar" }
func (t *EmailAguardar) Description() string {
	return "ESPERA chegar um e-mail de cadastro/verificação e devolve o código ou link de confirmação já " +
		"extraído. Bloqueia até o e-mail chegar OU até estourar timeout_seg. Chame logo DEPOIS de enviar um " +
		"formulário de cadastro (ou pedir reenvio de verificação). Por padrão só considera e-mails de " +
		"cadastro/verificação dos últimos desde_seg segundos. Restrinja com 'de' (remetente) e/ou 'assunto' " +
		"para não pegar o e-mail errado. 'extrair': 'auto' decide entre código e link; use 'link' ou 'codigo' " +
		"se souber o que espera."
}
func (t *EmailAguardar) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{
"de":{"type":"string","description":"Opcional. Remetente deve CONTER isto (ex.: 'bugcrowd', 'hackerone', 'no-reply@...')."},
"assunto":{"type":"string","description":"Opcional. Assunto deve CONTER isto (ex.: 'verify', 'confirme')."},
"contem":{"type":"string","description":"Opcional. Corpo/preview deve CONTER isto."},
"desde_seg":{"type":"integer","description":"Só e-mails dos últimos N segundos (padrão 180). Aumente se o envio demora."},
"apenas_cadastro":{"type":"boolean","description":"Padrão true: só e-mails de cadastro/verificação. false para qualquer e-mail que case os outros critérios."},
"extrair":{"type":"string","enum":["auto","codigo","link","corpo"],"description":"O que retornar em 'valor' (padrão auto)."},
"timeout_seg":{"type":"integer","description":"Quanto esperar, em segundos (padrão 120)."}
}}`)
}
func (t *EmailAguardar) Run(ctx context.Context, raw json.RawMessage) (string, error) {
	var args struct {
		De             string `json:"de"`
		Assunto        string `json:"assunto"`
		Contem         string `json:"contem"`
		DesdeSeg       int    `json:"desde_seg"`
		ApenasCadastro *bool  `json:"apenas_cadastro"`
		Extrair        string `json:"extrair"`
		TimeoutSeg     int    `json:"timeout_seg"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &args); err != nil {
			return "", err
		}
	}
	if args.TimeoutSeg <= 0 {
		args.TimeoutSeg = 120
	}
	if args.TimeoutSeg > 600 {
		args.TimeoutSeg = 600
	}
	c := emailClient{BaseURL: t.BaseURL, Token: t.Token}
	data, code, err := c.do(ctx, http.MethodPost, "/aguardar", args, time.Duration(args.TimeoutSeg+30)*time.Second)
	if err != nil {
		return "", err
	}
	if code != http.StatusOK {
		return "", fmt.Errorf("serviço de e-mail HTTP %d: %s", code, string(data))
	}
	var res emailResultado
	if err := json.Unmarshal(data, &res); err != nil {
		return "", err
	}
	if !res.Achou {
		msg := fmt.Sprintf("nenhum e-mail de cadastro casou os critérios em %ds.", res.EsperouSeg)
		if res.Erro != "" {
			msg += " (aviso: " + res.Erro + ")"
		}
		msg += " Pode reenviar a verificação e chamar de novo com desde_seg/timeout_seg maiores."
		return msg, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "📧 e-mail recebido (esperei %ds)\n", res.EsperouSeg)
	if res.Mensagem != nil {
		b.WriteString(res.Mensagem.formata())
	}
	switch res.TipoExtraido {
	case "codigo":
		fmt.Fprintf(&b, "CÓDIGO: %s\n", res.Valor)
	case "link":
		fmt.Fprintf(&b, "LINK: %s\n", res.Valor)
	}
	if res.Mensagem != nil && res.Mensagem.WebLink != "" {
		fmt.Fprintf(&b, "abrir no webmail: %s\n", res.Mensagem.WebLink)
	}
	if res.Mensagem != nil {
		corpo := res.Mensagem.Corpo
		if corpo == "" {
			corpo = res.Mensagem.Preview
		}
		fmt.Fprintf(&b, "--- corpo ---\n%s\n", truncaCorpo(corpo, 1500))
	}
	return b.String(), nil
}

// ---- email_listar ----

type EmailListar struct {
	BaseURL string
	Token   string
}

func (t *EmailListar) Name() string { return "email_listar" }
func (t *EmailListar) Description() string {
	return "Lista (sem esperar) os e-mails de cadastro/verificação recentes da caixa. Útil para recuperar um " +
		"link/código que chegou antes de você chamar email_aguardar, ou para ver o que já caiu na caixa. " +
		"Filtros opcionais: de, assunto, contem, desde_seg (padrão 24h), n (quantos)."
}
func (t *EmailListar) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{
"de":{"type":"string","description":"Opcional. Remetente contém."},
"assunto":{"type":"string","description":"Opcional. Assunto contém."},
"contem":{"type":"string","description":"Opcional. Corpo/preview contém."},
"desde_seg":{"type":"integer","description":"Janela em segundos (padrão 86400 = 24h)."},
"n":{"type":"integer","description":"Máximo de itens (padrão 20)."}
}}`)
}
func (t *EmailListar) Run(ctx context.Context, raw json.RawMessage) (string, error) {
	var args struct {
		De       string `json:"de"`
		Assunto  string `json:"assunto"`
		Contem   string `json:"contem"`
		DesdeSeg int    `json:"desde_seg"`
		N        int    `json:"n"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &args); err != nil {
			return "", err
		}
	}
	q := url.Values{}
	if args.De != "" {
		q.Set("de", args.De)
	}
	if args.Assunto != "" {
		q.Set("assunto", args.Assunto)
	}
	if args.Contem != "" {
		q.Set("contem", args.Contem)
	}
	if args.DesdeSeg > 0 {
		q.Set("desde_seg", fmt.Sprintf("%d", args.DesdeSeg))
	}
	n := args.N
	if n <= 0 {
		n = 20
	}
	q.Set("n", fmt.Sprintf("%d", n))

	c := emailClient{BaseURL: t.BaseURL, Token: t.Token}
	data, code, err := c.do(ctx, http.MethodGet, "/mensagens?"+q.Encode(), nil, 30*time.Second)
	if err != nil {
		return "", err
	}
	if code != http.StatusOK {
		return "", fmt.Errorf("serviço de e-mail HTTP %d: %s", code, string(data))
	}
	var lst struct {
		Total int `json:"total"`
		Itens []struct {
			Mensagem     *emailMensagem `json:"mensagem"`
			Valor        string         `json:"valor"`
			TipoExtraido string         `json:"tipo_extraido"`
		} `json:"itens"`
	}
	if err := json.Unmarshal(data, &lst); err != nil {
		return "", err
	}
	if lst.Total == 0 {
		return "nenhum e-mail de cadastro na janela pedida.", nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d e-mail(s) de cadastro:\n", lst.Total)
	for i, it := range lst.Itens {
		if it.Mensagem == nil {
			continue
		}
		rem := it.Mensagem.De
		if it.Mensagem.DeNome != "" {
			rem = it.Mensagem.DeNome
		}
		fmt.Fprintf(&b, "%d) [%s] %s — %q\n   %s: %s\n", i+1,
			it.Mensagem.RecebidoEm, rem, it.Mensagem.Assunto, it.TipoExtraido, it.Valor)
	}
	return b.String(), nil
}
