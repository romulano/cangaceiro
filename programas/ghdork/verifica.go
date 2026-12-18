package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type Veredito string

const (
	VIVA           Veredito = "VIVA"
	MORTA          Veredito = "MORTA"
	NAOVERIFICAVEL Veredito = "NAO VERIFICAVEL"
)

type Resultado struct {
	Veredito Veredito
	Detalhe  string
	Status   int
}

type verificador struct {
	cl  *http.Client
	lig bool
}

func novoVerificador(ligado bool) *verificador {
	return &verificador{cl: &http.Client{Timeout: 20 * time.Second}, lig: ligado}
}

func (v *verificador) verificar(ctx context.Context, p Padrao, valor, contexto string) Resultado {
	if !v.lig {
		return Resultado{NAOVERIFICAVEL, "verificação desligada por -sem-verificar", 0}
	}
	if p.Verif == "" {
		return Resultado{NAOVERIFICAVEL,
			"não há checagem de liveness conhecida para " + p.Provedor + " que seja somente leitura", 0}
	}
	switch p.Verif {
	case "aws":
		return v.aws(ctx, valor, contexto)
	case "openai":
		return v.bearer(ctx, "https://api.openai.com/v1/models", valor, "modelos disponíveis", jsonConta("", "organization"))
	case "anthropic":
		return v.cabecalho(ctx, "https://api.anthropic.com/v1/models", "x-api-key", valor,
			map[string]string{"anthropic-version": "2023-06-01"}, "modelos disponíveis")
	case "groq":
		return v.bearer(ctx, "https://api.groq.com/openai/v1/models", valor, "modelos disponíveis", nil)
	case "mistral":
		return v.bearer(ctx, "https://api.mistral.ai/v1/models", valor, "modelos disponíveis", nil)
	case "deepseek":
		return v.bearer(ctx, "https://api.deepseek.com/models", valor, "modelos disponíveis", nil)
	case "xai":
		return v.bearer(ctx, "https://api.x.ai/v1/models", valor, "modelos disponíveis", nil)
	case "huggingface":
		return v.bearer(ctx, "https://huggingface.co/api/whoami-v2", valor, "identidade", jsonConta("name", "type"))
	case "replicate":
		return v.cabecalho(ctx, "https://api.replicate.com/v1/account", "Authorization", "Token "+valor, nil, "identidade")
	case "github":
		return v.cabecalho(ctx, apiBase+"/user", "Authorization", "Bearer "+valor, nil, "identidade")
	case "gitlab":
		return v.cabecalho(ctx, "https://gitlab.com/api/v4/user", "PRIVATE-TOKEN", valor, nil, "identidade")
	case "stripe":
		return v.basic(ctx, "https://api.stripe.com/v1/account", valor, "", "identidade da conta")
	case "sendgrid":
		return v.bearer(ctx, "https://api.sendgrid.com/v3/scopes", valor, "escopos da chave", nil)
	case "slack":
		return v.slack(ctx, valor)
	case "npm":
		return v.bearer(ctx, "https://registry.npmjs.org/-/whoami", valor, "identidade", jsonConta("username"))
	case "digitalocean":
		return v.bearer(ctx, "https://api.digitalocean.com/v2/account", valor, "identidade da conta", nil)
	case "google":
		return v.google(ctx, valor)
	case "telegram":
		return v.telegram(ctx, valor)
	}
	return Resultado{NAOVERIFICAVEL, "verificador " + p.Verif + " não implementado", 0}
}

func (v *verificador) req(ctx context.Context, url string, hdr map[string]string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", toolName+"/"+versao)
	for k, val := range hdr {
		req.Header.Set(k, val)
	}
	res, err := v.cl.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 256<<10))
	return res.StatusCode, b, nil
}

func (v *verificador) bearer(ctx context.Context, url, tok, oque string, extrai func([]byte) string) Resultado {
	st, b, err := v.req(ctx, url, map[string]string{"Authorization": "Bearer " + tok})
	return v.finalizar(st, b, err, oque, extrai)
}

func (v *verificador) cabecalho(ctx context.Context, url, k, val string, extra map[string]string, oque string) Resultado {
	h := map[string]string{k: val}
	for a, b := range extra {
		h[a] = b
	}
	st, b, err := v.req(ctx, url, h)
	return v.finalizar(st, b, err, oque, jsonConta("login", "name", "id", "username"))
}

func (v *verificador) basic(ctx context.Context, url, user, pass, oque string) Resultado {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return Resultado{NAOVERIFICAVEL, err.Error(), 0}
	}
	req.SetBasicAuth(user, pass)
	req.Header.Set("User-Agent", toolName+"/"+versao)
	res, err := v.cl.Do(req)
	if err != nil {
		return Resultado{NAOVERIFICAVEL, "rede: " + err.Error(), 0}
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 256<<10))
	return v.finalizar(res.StatusCode, b, nil, oque, jsonConta("id", "email", "business_profile"))
}

func (v *verificador) finalizar(st int, corpo []byte, err error, oque string, extrai func([]byte) string) Resultado {
	if err != nil {
		return Resultado{NAOVERIFICAVEL, "rede: " + err.Error(), 0}
	}
	switch {
	case st >= 200 && st < 300:
		d := oque
		if extrai != nil {
			if x := extrai(corpo); x != "" {
				d = x
			}
		}
		return Resultado{VIVA, d, st}
	case st == 401 || st == 403:
		return Resultado{MORTA, fmt.Sprintf("HTTP %d — %s", st, primeiraMsg(corpo)), st}
	case st == 429:
		return Resultado{NAOVERIFICAVEL, "HTTP 429 no provedor: limite de taxa, não resposta sobre a chave", st}
	default:
		return Resultado{NAOVERIFICAVEL, fmt.Sprintf("HTTP %d inesperado — %s", st, primeiraMsg(corpo)), st}
	}
}

func jsonConta(campos ...string) func([]byte) string {
	return func(b []byte) string {
		var m map[string]any
		if json.Unmarshal(b, &m) != nil {
			return ""
		}
		var partes []string
		for _, c := range campos {
			if c == "" {
				continue
			}
			if v, ok := m[c]; ok && v != nil {
				partes = append(partes, fmt.Sprintf("%s=%v", c, v))
			}
		}
		return strings.Join(partes, " ")
	}
}

func (v *verificador) slack(ctx context.Context, tok string) Resultado {
	st, b, err := v.req(ctx, "https://slack.com/api/auth.test",
		map[string]string{"Authorization": "Bearer " + tok})
	if err != nil {
		return Resultado{NAOVERIFICAVEL, "rede: " + err.Error(), 0}
	}
	var m struct {
		OK    bool   `json:"ok"`
		Erro  string `json:"error"`
		Time  string `json:"team"`
		User  string `json:"user"`
		TeamI string `json:"team_id"`
	}
	_ = json.Unmarshal(b, &m)
	if m.OK {
		return Resultado{VIVA, fmt.Sprintf("team=%s (%s) user=%s", m.Time, m.TeamI, m.User), st}
	}
	if m.Erro != "" {
		return Resultado{MORTA, "auth.test respondeu error=" + m.Erro, st}
	}
	return Resultado{NAOVERIFICAVEL, fmt.Sprintf("HTTP %d sem veredito no corpo", st), st}
}

func (v *verificador) google(ctx context.Context, chave string) Resultado {
	st, b, err := v.req(ctx,
		"https://maps.googleapis.com/maps/api/geocode/json?address=1&key="+chave, nil)
	if err != nil {
		return Resultado{NAOVERIFICAVEL, "rede: " + err.Error(), 0}
	}
	var m struct {
		Status string `json:"status"`
		Erro   string `json:"error_message"`
	}
	_ = json.Unmarshal(b, &m)
	switch m.Status {
	case "OK", "ZERO_RESULTS":
		return Resultado{VIVA, "Geocoding API aceitou a chave (status " + m.Status + ")", st}
	case "REQUEST_DENIED":
		if strings.Contains(strings.ToLower(m.Erro), "not authorized") ||
			strings.Contains(strings.ToLower(m.Erro), "api key not valid") {
			return Resultado{MORTA, "REQUEST_DENIED: " + m.Erro, st}
		}
		return Resultado{NAOVERIFICAVEL,
			"REQUEST_DENIED (" + m.Erro + ") — a chave pode ser válida para OUTRA API do Google", st}
	default:
		return Resultado{NAOVERIFICAVEL, "status " + m.Status + " " + m.Erro, st}
	}
}

func (v *verificador) telegram(ctx context.Context, tok string) Resultado {
	st, b, err := v.req(ctx, "https://api.telegram.org/bot"+tok+"/getMe", nil)
	if err != nil {
		return Resultado{NAOVERIFICAVEL, "rede: " + err.Error(), 0}
	}
	var m struct {
		OK     bool `json:"ok"`
		Result struct {
			User string `json:"username"`
			ID   int64  `json:"id"`
		} `json:"result"`
		Desc string `json:"description"`
	}
	_ = json.Unmarshal(b, &m)
	if m.OK {
		return Resultado{VIVA, fmt.Sprintf("bot @%s (id %d)", m.Result.User, m.Result.ID), st}
	}
	return Resultado{MORTA, m.Desc, st}
}

var reSecretAWS = regexp.MustCompile(`(?i)aws_?secret_?access_?key["'\s:=]+([A-Za-z0-9/+=]{40})`)

func (v *verificador) aws(ctx context.Context, akid, contexto string) Resultado {
	m := reSecretAWS.FindStringSubmatch(contexto)
	if m == nil {
		return Resultado{NAOVERIFICAVEL,
			"achei o AKID mas não o secret no mesmo arquivo; sem o par, sts:GetCallerIdentity não pode ser assinado", 0}
	}
	secret := m[1]

	const host = "sts.amazonaws.com"
	agora := time.Now().UTC()
	data := agora.Format("20060102")
	stamp := agora.Format("20060102T150405Z")
	corpo := "Action=GetCallerIdentity&Version=2011-06-15"
	hashCorpo := sha256hex([]byte(corpo))

	canonico := strings.Join([]string{
		"POST", "/", "",
		"content-type:application/x-www-form-urlencoded; charset=utf-8\n" +
			"host:" + host + "\n" +
			"x-amz-date:" + stamp + "\n",
		"content-type;host;x-amz-date",
		hashCorpo,
	}, "\n")

	escopo := data + "/us-east-1/sts/aws4_request"
	paraAssinar := strings.Join([]string{"AWS4-HMAC-SHA256", stamp, escopo, sha256hex([]byte(canonico))}, "\n")

	k := hmacSHA([]byte("AWS4"+secret), data)
	k = hmacSHA(k, "us-east-1")
	k = hmacSHA(k, "sts")
	k = hmacSHA(k, "aws4_request")
	assinatura := hex.EncodeToString(hmacSHA(k, paraAssinar))

	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+host+"/", strings.NewReader(corpo))
	if err != nil {
		return Resultado{NAOVERIFICAVEL, err.Error(), 0}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	req.Header.Set("X-Amz-Date", stamp)
	req.Header.Set("Authorization", fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=content-type;host;x-amz-date, Signature=%s",
		akid, escopo, assinatura))

	res, err := v.cl.Do(req)
	if err != nil {
		return Resultado{NAOVERIFICAVEL, "rede: " + err.Error(), 0}
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	texto := string(b)

	if res.StatusCode == 200 {
		arn := entre(texto, "<Arn>", "</Arn>")
		conta := entre(texto, "<Account>", "</Account>")
		return Resultado{VIVA, fmt.Sprintf("conta=%s arn=%s", conta, arn), res.StatusCode}
	}
	cod := entre(texto, "<Code>", "</Code>")
	if cod == "" {
		cod = fmt.Sprintf("HTTP %d", res.StatusCode)
	}
	if cod == "InvalidClientTokenId" || cod == "SignatureDoesNotMatch" || cod == "AccessDenied" {
		return Resultado{MORTA, "STS respondeu " + cod, res.StatusCode}
	}
	return Resultado{NAOVERIFICAVEL, "STS respondeu " + cod, res.StatusCode}
}

func hmacSHA(key []byte, dado string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(dado))
	return h.Sum(nil)
}

func sha256hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func entre(s, a, b string) string {
	i := strings.Index(s, a)
	if i < 0 {
		return ""
	}
	j := strings.Index(s[i+len(a):], b)
	if j < 0 {
		return ""
	}
	return s[i+len(a) : i+len(a)+j]
}
