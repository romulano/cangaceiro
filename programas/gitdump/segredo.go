package main

import (
	"math"
	"path"
	"regexp"
	"strings"
)

type achadoSegredo struct {
	Tipo    string
	Servico string
	Chave   string
	Usuario string
	Valor   string
	Linha   int
	Trecho  string
	Forte   bool
}

type regraForte struct {
	nome    string
	servico string
	re      *regexp.Regexp
	grupo   int
}

var regrasFortes = []regraForte{
	{"aws-access-key", "aws", regexp.MustCompile(`\b((?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|AROA)[A-Z0-9]{16})\b`), 1},
	{"chave-privada", "ssh", regexp.MustCompile(`-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----`), 0},
	{"token-github", "github", regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{36,})\b`), 1},
	{"token-slack", "slack", regexp.MustCompile(`\b(xox[baprs]-[A-Za-z0-9-]{10,})`), 1},
	{"token-google-api", "google", regexp.MustCompile(`\b(AIza[0-9A-Za-z_\-]{35})\b`), 1},
	{"token-stripe", "stripe", regexp.MustCompile(`\b((?:sk|rk)_live_[0-9a-zA-Z]{16,})\b`), 1},
	{"token-sendgrid", "sendgrid", regexp.MustCompile(`\b(SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,})\b`), 1},
	{"token-npm", "npm", regexp.MustCompile(`\b(npm_[A-Za-z0-9]{36})\b`), 1},
	{"jwt", "jwt", regexp.MustCompile(`\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})`), 1},
	{"hash-bcrypt", "hash", regexp.MustCompile(`(\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53})`), 1},
	{"hash-sha512crypt", "hash", regexp.MustCompile(`(\$6\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86})`), 1},
}

var reConexao = regexp.MustCompile(`\b(mysql|mariadb|postgres|postgresql|mongodb\+srv|mongodb|redis|amqp|ftp|smtp|sftp)://([^:@/\s"']{1,64}):([^@/\s"']{1,128})@`)

var reAtribuicao = regexp.MustCompile(`(?i)\b([A-Za-z_][A-Za-z0-9_.\-]{2,48})\s*[:=]{1,2}>?\s*(?:["'` + "`" + `]([^"'` + "`" + `\r\n]{4,256})["'` + "`" + `]|([^\s"'` + "`" + `;,)\]}\r\n]{6,256}))`)

var reChaveSensivel = regexp.MustCompile(`(?i)(pass(word|wd|phrase)?|pwd|secret(_?key)?|token|api[_.\-]?key|access[_.\-]?key|private[_.\-]?key|auth[_.\-]?key|client[_.\-]?secret|credential|db[_.\-]?pass|encryption[_.\-]?key|signing[_.\-]?key|master[_.\-]?key|session[_.\-]?key)$`)

var rePlaceholder = regexp.MustCompile(`(?i)^(os\.environ|process\.env|env\(|getenv|system\.getenv|config\(|secrets?\.|vault:|aws:|\$\{|\{\{|<[^>]*>|%[sd]|null|nil|none|true|false|undefined|xxx+|\*{3,}|\.{3,}|change[_-]?(me|this)|your[-_\w]*|my[_-]?(password|secret)|example|examplekey|test(ing)?|dummy|sample|placeholder|replace[_-]?me|todo|fixme|redacted|hidden|removed|secret|password|passwd|123456|admin|abc123|foobar)$`)

var reInterpolacao = regexp.MustCompile(`\$\{|\{\{|%\(|\$\(|<%=|#\{`)

var rePrefixoValor = regexp.MustCompile(`(?i)^(os\.environ|process\.env|import\.meta\.env|getenv|env\(|config\(|secrets?\.|vault:|aws:|gcp:|azure:|arn:aws)`)

func arquivoDeExemplo(p string) bool {
	b := strings.ToLower(path.Base(p))
	for _, s := range []string{".example", ".sample", ".dist", ".template", "example.", "sample."} {
		if strings.Contains(b, s) {
			return true
		}
	}
	return strings.Contains(strings.ToLower(p), "/node_modules/") ||
		strings.Contains(strings.ToLower(p), "/vendor/") ||
		strings.Contains(strings.ToLower(p), "/test/fixtures/")
}

func binario(b []byte) bool {
	n := len(b)
	if n > 8000 {
		n = 8000
	}
	for i := 0; i < n; i++ {
		if b[i] == 0 {
			return true
		}
	}
	return false
}

func entropia(s string) float64 {
	if s == "" {
		return 0
	}
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	var h float64
	for _, f := range freq {
		if f == 0 {
			continue
		}
		p := float64(f) / float64(len(s))
		h -= p * math.Log2(p)
	}
	return h
}

func varrerSegredos(caminho string, dados []byte) []achadoSegredo {
	if binario(dados) || len(dados) > 4<<20 {
		return nil
	}
	exemplo := arquivoDeExemplo(caminho)
	texto := string(dados)
	var out []achadoSegredo
	vistos := map[string]bool{}

	add := func(a achadoSegredo) {
		k := a.Tipo + "\x00" + a.Valor + "\x00" + a.Chave
		if vistos[k] {
			return
		}
		vistos[k] = true
		out = append(out, a)
	}

	linhas := strings.Split(texto, "\n")
	for i, l := range linhas {
		if len(l) > 4096 {
			l = l[:4096]
		}
		num := i + 1
		trecho := strings.TrimSpace(l)

		for _, r := range regrasFortes {
			for _, m := range r.re.FindAllStringSubmatch(l, -1) {
				val := m[r.grupo]
				if r.nome == "chave-privada" {
					val = strings.TrimSpace(m[0])
				}
				add(achadoSegredo{Tipo: r.nome, Servico: r.servico, Valor: val,
					Linha: num, Trecho: corta(trecho), Forte: true, Chave: nomeAntesDe(l)})
			}
		}
		for _, m := range reConexao.FindAllStringSubmatch(l, -1) {
			if rePlaceholder.MatchString(m[3]) || reInterpolacao.MatchString(m[3]) {
				continue
			}
			serv := m[1]
			if serv == "mongodb+srv" {
				serv = "mongodb"
			}
			add(achadoSegredo{Tipo: "string-de-conexao", Servico: serv, Usuario: m[2],
				Valor: m[3], Linha: num, Trecho: corta(trecho), Forte: true,
				Chave: nomeAntesDe(l)})
		}
		if exemplo {
			continue
		}
		for _, m := range reAtribuicao.FindAllStringSubmatch(l, -1) {
			chave := m[1]
			val := m[2]
			if val == "" {
				val = m[3]
			}
			if !reChaveSensivel.MatchString(chave) {
				continue
			}
			if !valorPlausivel(chave, val) {
				continue
			}
			serv := servicoPelaChave(chave)
			tipo := "atribuicao"
			add(achadoSegredo{Tipo: tipo, Servico: serv, Chave: chave, Valor: val,
				Linha: num, Trecho: corta(trecho)})
		}
	}
	return out
}

func valorPlausivel(chave, val string) bool {
	v := strings.TrimSpace(val)
	v = strings.Trim(v, `"'`+"`")
	v = strings.TrimSuffix(v, ",")
	v = strings.TrimSuffix(v, ";")
	if len(v) < 6 || len(v) > 256 {
		return false
	}
	if rePlaceholder.MatchString(v) || reInterpolacao.MatchString(v) {
		return false
	}
	if strings.ContainsAny(v, "()[]") && strings.ContainsAny(v, ".") {
		return false
	}
	if desbalanceado(v) {
		return false
	}
	if rePrefixoValor.MatchString(v) {
		return false
	}
	if strings.EqualFold(v, chave) {
		return false
	}
	if strings.Count(v, " ") > 2 {
		return false
	}
	if repetido(v) {
		return false
	}
	if soDigitos(v) && len(v) < 12 {
		return false
	}
	if entropia(v) < 2.5 {
		return false
	}
	return true
}

func desbalanceado(s string) bool {
	return strings.Count(s, "(") != strings.Count(s, ")") ||
		strings.Count(s, "[") != strings.Count(s, "]") ||
		strings.Count(s, "{") != strings.Count(s, "}")
}

func repetido(s string) bool {
	for i := 1; i < len(s); i++ {
		if s[i] != s[0] {
			return false
		}
	}
	return true
}

func soDigitos(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

var reNomeAntes = regexp.MustCompile(`(?i)\b([A-Za-z_][A-Za-z0-9_.\-]{2,48})\s*[:=]`)

func nomeAntesDe(l string) string {
	if m := reNomeAntes.FindStringSubmatch(l); m != nil {
		return m[1]
	}
	return ""
}

func servicoPelaChave(chave string) string {
	c := strings.ToLower(chave)
	switch {
	case strings.Contains(c, "aws"):
		return "aws"
	case strings.HasPrefix(c, "secret_key") || c == "secret_key" || strings.Contains(c, "flask"):
		return "flask"
	case strings.Contains(c, "django"):
		return "django"
	case strings.Contains(c, "jwt"):
		return "jwt"
	case strings.Contains(c, "mysql") || strings.Contains(c, "mariadb"):
		return "mysql"
	case strings.Contains(c, "postgres") || strings.Contains(c, "pg_"):
		return "postgres"
	case strings.Contains(c, "mongo"):
		return "mongodb"
	case strings.Contains(c, "redis"):
		return "redis"
	case strings.Contains(c, "smtp") || strings.Contains(c, "mail"):
		return "smtp"
	case strings.Contains(c, "ssh"):
		return "ssh"
	case strings.Contains(c, "db") || strings.Contains(c, "database"):
		return "database"
	}
	return "generico"
}

func corta(s string) string {
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}

func mascarar(v string) string {
	v = strings.ReplaceAll(v, "\n", " ")
	if len(v) <= 10 {
		return strings.Repeat("•", len(v))
	}
	return v[:4] + strings.Repeat("•", 6) + v[len(v)-4:]
}

func interessante(p string) bool {
	b := strings.ToLower(path.Base(p))
	l := strings.ToLower(p)
	switch {
	case strings.HasPrefix(b, ".env") || strings.HasSuffix(b, ".env"):
		return true
	case b == "docker-compose.yml" || b == "docker-compose.yaml" || b == "dockerfile":
		return true
	case b == "settings.py" || b == "local_settings.py" || b == "wp-config.php" ||
		b == "config.php" || b == "database.php" || b == "credentials" || b == ".npmrc" ||
		b == ".netrc" || b == "id_rsa" || b == "id_ed25519" || b == ".htpasswd":
		return true
	case strings.HasPrefix(b, "config.") || strings.HasPrefix(b, "configuration."):
		return true
	case strings.HasSuffix(b, ".sql") || strings.HasSuffix(b, ".pem") ||
		strings.HasSuffix(b, ".key") || strings.HasSuffix(b, ".p12") ||
		strings.HasSuffix(b, ".pfx") || strings.HasSuffix(b, ".jks"):
		return true
	case strings.Contains(l, ".github/workflows/") || strings.Contains(l, ".gitlab-ci"):
		return true
	case b == "makefile" || b == "procfile" || b == "ansible.cfg" || b == "terraform.tfvars":
		return true
	}
	return false
}

func ponteiroLFS(b []byte) bool {
	return strings.HasPrefix(string(b), "version https://git-lfs.github.com/spec/v1")
}

func cifrado(b []byte) bool {
	if len(b) < 10 {
		return false
	}
	if b[0] == 0 && string(b[1:10]) == "GITCRYPT\x00" {
		return true
	}
	return strings.HasPrefix(string(b), "\x00GITCRYPT") ||
		strings.HasPrefix(string(b), "-----BEGIN PGP MESSAGE-----")
}
