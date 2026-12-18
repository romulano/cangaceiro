package main

import (
	"math"
	"regexp"
	"strings"
)

type Padrao struct {
	Nome     string
	Provedor string
	Familia  string
	Re       *regexp.Regexp
	MinEnt   float64
	Dorks    []string
	Verif    string
}

var catalogo = []Padrao{
	{
		Nome: "aws-akid", Provedor: "AWS", Familia: "nuvem", Verif: "aws",
		Re:     regexp.MustCompile(`\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b`),
		MinEnt: 2.6,
		Dorks:  []string{`AKIA in:file`, `aws_secret_access_key in:file`, `AWS_SECRET_ACCESS_KEY filename:.env`},
	},
	{
		Nome: "aws-secret", Provedor: "AWS (secret)", Familia: "nuvem", Verif: "",
		Re:     regexp.MustCompile(`(?i)aws_?secret_?access_?key["'\s:=]+([A-Za-z0-9/+=]{40})\b`),
		MinEnt: 4.0,
		Dorks:  []string{`aws_secret_access_key in:file`},
	},
	{
		Nome: "gcp-apikey", Provedor: "Google", Familia: "nuvem", Verif: "google",
		Re:     regexp.MustCompile(`\b(AIza[0-9A-Za-z\-_]{35})\b`),
		MinEnt: 3.5,
		Dorks:  []string{`AIza in:file`, `AIzaSy filename:.env`},
	},
	{
		Nome: "gcp-sa", Provedor: "Google (service account)", Familia: "nuvem", Verif: "",
		Re:    regexp.MustCompile(`"type"\s*:\s*"service_account"[\s\S]{0,400}?"private_key_id"\s*:\s*"([a-f0-9]{40})"`),
		Dorks: []string{`"type": "service_account" "private_key_id" in:file`},
	},
	{
		Nome: "do-token", Provedor: "DigitalOcean", Familia: "nuvem", Verif: "digitalocean",
		Re:     regexp.MustCompile(`\b(dop_v1_[a-f0-9]{64})\b`),
		MinEnt: 3.4,
		Dorks:  []string{`dop_v1_ in:file`},
	},

	{
		Nome: "anthropic", Provedor: "Anthropic", Familia: "llm", Verif: "anthropic",
		Re:     regexp.MustCompile(`\b(sk-ant-(?:api03|admin01)-[A-Za-z0-9\-_]{80,120})\b`),
		MinEnt: 4.0,
		Dorks:  []string{`sk-ant-api03 in:file`, `ANTHROPIC_API_KEY filename:.env`},
	},
	{
		Nome: "openai-proj", Provedor: "OpenAI", Familia: "llm", Verif: "openai",
		Re:     regexp.MustCompile(`\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9\-_]{40,200})\b`),
		MinEnt: 4.0,
		Dorks:  []string{`sk-proj- in:file`, `OPENAI_API_KEY filename:.env`},
	},
	{
		Nome: "openai-legado", Provedor: "OpenAI (legado)", Familia: "llm", Verif: "openai",
		Re:     regexp.MustCompile(`\b(sk-[A-Za-z0-9]{48})\b`),
		MinEnt: 4.2,
		Dorks:  []string{`OPENAI_API_KEY in:file`},
	},
	{
		Nome: "groq", Provedor: "Groq", Familia: "llm", Verif: "groq",
		Re:     regexp.MustCompile(`\b(gsk_[A-Za-z0-9]{48,60})\b`),
		MinEnt: 4.0,
		Dorks:  []string{`gsk_ in:file`, `GROQ_API_KEY filename:.env`},
	},
	{
		Nome: "huggingface", Provedor: "HuggingFace", Familia: "llm", Verif: "huggingface",
		Re:     regexp.MustCompile(`\b(hf_[A-Za-z0-9]{34,40})\b`),
		MinEnt: 3.8,
		Dorks:  []string{`hf_ in:file`, `HUGGINGFACE_TOKEN filename:.env`},
	},
	{
		Nome: "replicate", Provedor: "Replicate", Familia: "llm", Verif: "replicate",
		Re:     regexp.MustCompile(`\b(r8_[A-Za-z0-9]{37,40})\b`),
		MinEnt: 3.8,
		Dorks:  []string{`r8_ in:file`, `REPLICATE_API_TOKEN filename:.env`},
	},
	{
		Nome: "xai", Provedor: "xAI", Familia: "llm", Verif: "xai",
		Re:     regexp.MustCompile(`\b(xai-[A-Za-z0-9]{80,90})\b`),
		MinEnt: 4.0,
		Dorks:  []string{`xai- in:file`, `XAI_API_KEY filename:.env`},
	},
	{
		Nome: "mistral", Provedor: "Mistral", Familia: "llm", Verif: "mistral",
		Re:     regexp.MustCompile(`(?i)mistral_api_key["'\s:=]+([A-Za-z0-9]{32})\b`),
		MinEnt: 3.8,
		Dorks:  []string{`MISTRAL_API_KEY filename:.env`},
	},
	{
		Nome: "deepseek", Provedor: "DeepSeek", Familia: "llm", Verif: "deepseek",
		Re:     regexp.MustCompile(`(?i)deepseek[_-]?api[_-]?key["'\s:=]+(sk-[a-f0-9]{32})\b`),
		MinEnt: 3.2,
		Dorks:  []string{`DEEPSEEK_API_KEY filename:.env`},
	},

	{
		Nome: "github-pat-fine", Provedor: "GitHub (fine-grained)", Familia: "vcs", Verif: "github",
		Re:     regexp.MustCompile(`\b(github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b`),
		MinEnt: 4.0,
		Dorks:  []string{`github_pat_ in:file`},
	},
	{
		Nome: "github-token", Provedor: "GitHub", Familia: "vcs", Verif: "github",
		Re:     regexp.MustCompile(`\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36})\b`),
		MinEnt: 3.8,
		Dorks:  []string{`ghp_ in:file`, `GITHUB_TOKEN filename:.env`},
	},
	{
		Nome: "gitlab-pat", Provedor: "GitLab", Familia: "vcs", Verif: "gitlab",
		Re:     regexp.MustCompile(`\b(glpat-[A-Za-z0-9\-_]{20,50})\b`),
		MinEnt: 3.6,
		Dorks:  []string{`glpat- in:file`},
	},

	{
		Nome: "stripe-live", Provedor: "Stripe", Familia: "pagamento", Verif: "stripe",
		Re:     regexp.MustCompile(`\b((?:sk|rk)_live_[A-Za-z0-9]{24,99})\b`),
		MinEnt: 3.8,
		Dorks:  []string{`sk_live_ in:file`, `STRIPE_SECRET_KEY filename:.env`},
	},
	{
		Nome: "shopify", Provedor: "Shopify", Familia: "pagamento", Verif: "",
		Re:     regexp.MustCompile(`\b(shpat_[a-fA-F0-9]{32})\b`),
		MinEnt: 3.2,
		Dorks:  []string{`shpat_ in:file`},
	},

	{
		Nome: "slack-token", Provedor: "Slack", Familia: "comunicacao", Verif: "slack",
		Re:     regexp.MustCompile(`\b(xox[baprs]-[A-Za-z0-9\-]{10,80})\b`),
		MinEnt: 3.0,
		Dorks:  []string{`xoxb- in:file`, `SLACK_TOKEN filename:.env`},
	},
	{
		Nome: "sendgrid", Provedor: "SendGrid", Familia: "comunicacao", Verif: "sendgrid",
		Re:     regexp.MustCompile(`\b(SG\.[A-Za-z0-9\-_]{20,25}\.[A-Za-z0-9\-_]{40,50})\b`),
		MinEnt: 4.0,
		Dorks:  []string{`SG. in:file SENDGRID`, `SENDGRID_API_KEY filename:.env`},
	},
	{
		Nome: "twilio-sid", Provedor: "Twilio", Familia: "comunicacao", Verif: "",
		Re:     regexp.MustCompile(`\b(AC[a-f0-9]{32})\b`),
		MinEnt: 3.2,
		Dorks:  []string{`TWILIO_ACCOUNT_SID filename:.env`},
	},
	{
		Nome: "telegram-bot", Provedor: "Telegram", Familia: "comunicacao", Verif: "telegram",
		Re:     regexp.MustCompile(`\b([0-9]{8,10}:AA[A-Za-z0-9_\-]{33})\b`),
		MinEnt: 3.6,
		Dorks:  []string{`api.telegram.org bot in:file`},
	},

	{
		Nome: "npm-token", Provedor: "npm", Familia: "pacote", Verif: "npm",
		Re:     regexp.MustCompile(`\b(npm_[A-Za-z0-9]{36})\b`),
		MinEnt: 3.8,
		Dorks:  []string{`npm_ filename:.npmrc`, `_authToken filename:.npmrc`},
	},
	{
		Nome: "pypi-token", Provedor: "PyPI", Familia: "pacote", Verif: "",
		Re:     regexp.MustCompile(`\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{50,})\b`),
		MinEnt: 4.0,
		Dorks:  []string{`pypi-AgEIcHlwaS5vcmc in:file`},
	},

	{
		Nome: "supabase-pat", Provedor: "Supabase", Familia: "dados", Verif: "",
		Re:     regexp.MustCompile(`\b(sbp_[a-f0-9]{40})\b`),
		MinEnt: 3.2,
		Dorks:  []string{`sbp_ in:file`},
	},
	{
		Nome: "jwt", Provedor: "JWT", Familia: "dados", Verif: "",
		Re:     regexp.MustCompile(`\b(eyJ[A-Za-z0-9\-_]{10,}\.eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,})\b`),
		MinEnt: 4.0,
		Dorks:  []string{`service_role eyJ in:file`},
	},

	{
		Nome: "chave-privada", Provedor: "chave privada PEM", Familia: "chave-privada", Verif: "",
		Re:    regexp.MustCompile(`(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)`),
		Dorks: []string{`"BEGIN RSA PRIVATE KEY" in:file`, `"BEGIN OPENSSH PRIVATE KEY" filename:id_rsa`},
	},
}

var literaisConhecidos = map[string]string{
	"AKIAIOSFODNN7EXAMPLE":                                         "exemplo canônico da documentação da AWS",
	"ASIAIOSFODNN7EXAMPLE":                                         "exemplo canônico da documentação da AWS",
	"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY":                     "secret de exemplo da documentação da AWS",
	"AIzaSyDdVgKwhZl0sTTTTTTTTTTTTTTTTTTTTT":                       "exemplo de chave do Google",
	"sk_" + "live_4eC39HqLyjWDarjtT1zdp7dc":                        "chave de teste publicada pela Stripe",
	"xoxb-" + "000000000000-000000000000-000000000000000000000000": "exemplo do Slack",
}

var marcadores = []string{
	"example", "yourkey", "your_key", "your-key", "youraccount", "your_api",
	"placeholder", "changeme", "change_me", "replaceme", "replace_me",
	"xxxxxx", "aaaaaa", "000000", "111111", "123456", "abcdef",
	"insert", "putyour", "notreal", "dummy", "sample", "redacted",
	"testkey", "test_key", "faketoken", "fake_token", "<your", "${", "{{",
}

type Recusa struct {
	Motivo   string
	Detalhe  string
	Entropia float64
}

func avaliar(p Padrao, valor, linha string) *Recusa {
	if motivo, ok := literaisConhecidos[valor]; ok {
		return &Recusa{Motivo: "literal-de-documentacao", Detalhe: motivo}
	}
	baixo := strings.ToLower(valor)
	for _, m := range marcadores {
		if strings.Contains(baixo, m) {
			return &Recusa{Motivo: "marcador-de-placeholder", Detalhe: "o valor contém " + m}
		}
	}
	if l := strings.ToLower(linha); strings.Contains(l, "your_") || strings.Contains(l, "<your") ||
		strings.Contains(l, "example.com") || strings.Contains(l, "changeme") {
		return &Recusa{Motivo: "linha-de-exemplo", Detalhe: "a linha em volta é de documentação"}
	}
	if p.MinEnt > 0 {
		corpo := semPrefixo(valor)
		if e := entropia(corpo); e < p.MinEnt {
			return &Recusa{Motivo: "entropia-baixa", Detalhe: "abaixo do mínimo do padrão", Entropia: e}
		}
	}
	return nil
}

func semPrefixo(v string) string {
	for _, pre := range []string{"sk-ant-api03-", "sk-ant-admin01-", "sk-proj-", "sk-svcacct-",
		"sk-admin-", "github_pat_", "dop_v1_", "sk_live_", "rk_live_", "shpat_", "npm_",
		"gsk_", "hf_", "r8_", "xai-", "sbp_", "glpat-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
		"AKIA", "ASIA", "ABIA", "ACCA", "AIza", "sk-", "SG."} {
		if strings.HasPrefix(v, pre) {
			return v[len(pre):]
		}
	}
	return v
}

func caminhoSuspeito(path string) string {
	p := strings.ToLower(path)
	base := p
	if i := strings.LastIndex(p, "/"); i >= 0 {
		base = p[i+1:]
	}
	for _, dir := range []string{"/test/", "/tests/", "/__tests__/", "/spec/", "/specs/",
		"/fixtures/", "/fixture/", "/testdata/", "/mocks/", "/mock/", "/stubs/",
		"/examples/", "/example/", "/samples/", "/sample/", "/docs/", "/doc/"} {
		if strings.Contains("/"+p, dir) {
			return "está em " + strings.Trim(dir, "/") + "/"
		}
	}
	for _, suf := range []string{"_test.go", ".test.ts", ".test.js", ".test.tsx", ".spec.ts",
		".spec.js", "_test.py", "test_.py", ".example", ".sample", ".dist", ".template"} {
		if strings.HasSuffix(base, suf) {
			return "nome de arquivo termina em " + suf
		}
	}
	for _, pre := range []string{"test_", "test-", "example.", "sample."} {
		if strings.HasPrefix(base, pre) {
			return "nome de arquivo começa com " + pre
		}
	}
	if strings.HasSuffix(base, ".md") || strings.HasSuffix(base, ".rst") ||
		strings.HasSuffix(base, ".txt") && strings.Contains(p, "readme") {
		return "é documentação"
	}
	return ""
}

func entropia(s string) float64 {
	if s == "" {
		return 0
	}
	var freq [256]float64
	n := 0
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
		n++
	}
	e := 0.0
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := c / float64(n)
		e -= p * math.Log2(p)
	}
	return e
}

type Bruto struct {
	Padrao Padrao
	Valor  string
	Linha  string
	NumLin int
	Recusa *Recusa
}

func casar(texto string, extras []Padrao) []Bruto {
	var out []Bruto
	vistos := map[string]bool{}
	linhas := strings.Split(texto, "\n")
	todos := append(append([]Padrao{}, extras...), catalogo...)
	for i, linha := range linhas {
		if len(linha) > 8000 {
			linha = linha[:8000]
		}
		for _, p := range todos {
			for _, m := range p.Re.FindAllStringSubmatch(linha, -1) {
				valor := m[len(m)-1]
				chave := p.Nome + "\x00" + valor
				if vistos[chave] {
					continue
				}
				vistos[chave] = true
				out = append(out, Bruto{Padrao: p, Valor: valor, Linha: strings.TrimSpace(linha),
					NumLin: i + 1, Recusa: avaliar(p, valor, linha)})
				break
			}
		}
	}
	return out
}
