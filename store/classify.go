package store

import (
	"sort"
	"strconv"
	"strings"
)

// Classificação FIXA dos conhecimentos em DOMÍNIOS de ataque.
//
// O domínio de cada item é DERIVADO (não persistido) de category+tags+título, para
// que as ~39 categorias livres (e as que entrarem depois) caiam sempre
// num conjunto pequeno e estável. Serve a dois fins:
//   - o planner recebe no prompt só o MAPA (domínio: nº de itens + sub-categorias),
//     em vez de um despejo de dezenas de itens, e escolhe os domínios do alvo;
//   - o worker busca o detalhe por superfície com knowledge (action=search),
//     podendo estreitar por domain=<slug>.

// DomainOrder é a ordem canônica (também a prioridade do classificador no estágio 2,
// quando a categoria não resolve e caímos para tags/título).
var DomainOrder = []string{
	"active-directory",
	"ia-agentes",
	"nuvem",
	"acesso-identidade",
	"injecao",
	"ssrf-redirect",
	"arquivos-exec",
	"api",
	"cripto",
	"logica-negocio",
	"config-exposicao",
	"rede-infra",
	"binario",
	"posexploracao",
	"mobile",
	"recon",
	"outros",
}

const DomainOther = "outros"

// catDomain mapeia uma categoria crua (minúscula) direto para um domínio. Cobre as
// categorias que já existem na base mais sinônimos comuns; o prefixo "ad-" e o estágio 2
// cuidam do resto.
var catDomain = map[string]string{
	// acesso / identidade
	"idor": "acesso-identidade", "bola": "acesso-identidade",
	"access-control": "acesso-identidade", "broken-access-control": "acesso-identidade",
	"auth": "acesso-identidade", "authentication": "acesso-identidade", "authorization": "acesso-identidade",
	"jwt": "acesso-identidade", "oauth": "acesso-identidade", "oauth2": "acesso-identidade",
	"saml": "acesso-identidade", "session": "acesso-identidade",
	"account-takeover": "acesso-identidade", "ato": "acesso-identidade",
	"mass-assignment": "acesso-identidade", "idp": "acesso-identidade",
	// injeção
	"injection": "injecao", "sqli": "injecao", "sql-injection": "injecao",
	"nosqli": "injecao", "nosql": "injecao", "ssti": "injecao",
	"cmdi": "injecao", "command-injection": "injecao", "rce": "injecao",
	"xss": "injecao", "lfi": "injecao", "rfi": "injecao", "xxe": "injecao",
	"path-traversal": "injecao", "traversal": "injecao", "ldapi": "injecao",
	// ssrf / redirect
	"ssrf": "ssrf-redirect", "redirect": "ssrf-redirect",
	"open-redirect": "ssrf-redirect", "csrf": "ssrf-redirect",
	// arquivos / execução
	"upload": "arquivos-exec", "file-upload": "arquivos-exec",
	"deserialization": "arquivos-exec", "deserialize": "arquivos-exec",
	// api
	"graphql": "api", "api": "api", "grpc": "api",
	// lógica de negócio
	"logic": "logica-negocio", "logica": "logica-negocio",
	"business-logic": "logica-negocio", "race": "logica-negocio",
	// config / exposição
	"config": "config-exposicao", "misconfig": "config-exposicao", "misconfiguration": "config-exposicao",
	"secrets": "config-exposicao", "secret": "config-exposicao", "cors": "config-exposicao",
	"headers": "config-exposicao", "header": "config-exposicao", "logging": "config-exposicao",
	"supply-chain": "config-exposicao", "supplychain": "config-exposicao",
	"integrity": "config-exposicao", "exposure": "config-exposicao",
	// rede / infra
	"rede": "rede-infra", "network": "rede-infra", "infra": "rede-infra",
	"smb": "rede-infra", "snmp": "rede-infra", "rpc": "rede-infra",
	"ftp": "rede-infra", "database": "rede-infra", "db": "rede-infra",
	// active directory
	"ad": "active-directory", "kerberos": "active-directory",
	// nuvem
	"nuvem": "nuvem", "cloud": "nuvem", "aws": "nuvem", "azure": "nuvem", "gcp": "nuvem",
	// cripto
	"crypto": "cripto", "cripto": "cripto", "tls": "cripto", "ssl": "cripto",
	// ia / agentes
	"llm": "ia-agentes", "agentic": "ia-agentes", "agent": "ia-agentes",
	"mcp": "ia-agentes", "rag": "ia-agentes", "ai": "ia-agentes",
	// binário / memória / kernel
	"pwn": "binario", "binary": "binario", "binario": "binario", "binary-exploitation": "binario",
	"memory-corruption": "binario", "heap": "binario", "rop": "binario", "kernel": "binario",
	"kernel-exploitation": "binario", "uaf": "binario", "sandbox-escape": "binario",
	"vm-escape": "binario", "interpreter": "binario", "compiler": "binario", "jit": "binario",
	// pós-exploração
	"privesc": "posexploracao", "posexploracao": "posexploracao",
	"post-exploit": "posexploracao", "postexploitation": "posexploracao",
	"kubernetes": "posexploracao", "k8s": "posexploracao",
	"container": "posexploracao", "containers": "posexploracao", "docker": "posexploracao",
	"pivot": "posexploracao", "persistence": "posexploracao",
	// mobile
	"mobile": "mobile", "android": "mobile", "ios": "mobile",
	// recon
	"recon": "recon", "osint": "recon", "enumeration": "recon", "fingerprint": "recon",
}

// domainKeywords alimenta o estágio 2: quando a categoria é vazia/desconhecida, varre
// tags+título procurando estes trechos, na ordem de DomainOrder.
var domainKeywords = map[string][]string{
	"active-directory":  {"active directory", "kerber", "ntlm", "kerberoast", "asrep", "dcsync", "adcs", "ad cs", "gpo", "silver ticket", "golden ticket"},
	"ia-agentes":        {"llm", "prompt inject", "prompt-inject", "jailbreak", "mcp", " rag", "tool poison", "agent"},
	"nuvem":             {"imds", "169.254.169.254", "metadata", "s3 bucket", " s3 ", "aws ", "azure", "gcp", "cloud", "nuvem"},
	"acesso-identidade": {"idor", "bola", "authz", "authoriz", "autoriz", "autentic", "login", "senha", "password", "session", "sessão", "cookie", "oauth", "saml", "jwt", "mass assignment", "mass-assignment", "parameter pollution", "privil", "account", "conta", "2fa", "otp", "recuper", "revog", "revoc", "revok"},
	"injecao":           {"sql", "nosql", "ssti", "template inject", "command inj", "comando", "xxe", "lfi", "rfi", "path traversal", "traversal", "xss", "inject", "injeç", "smuggling", "desync", "request smuggling", "http request smuggling", "prototype pollution", "prototype-pollution", "proto pollution"},
	"ssrf-redirect":     {"ssrf", "server-side request", "open redirect", "redirect", "csrf", "request forgery"},
	"arquivos-exec":     {"upload", "deserial", "desserial", "imagemagick", "ghostscript", "ffmpeg", "webshell", "file write"},
	"api":               {"graphql", "introspection", "rest api", " api "},
	"cripto":            {"crypto", "cripto", " tls", " ssl", "cipher", "cifra", "hmac", "assinatura", "certificad"},
	"logica-negocio":    {"logic", "lógica", "logica", "race", "toctou", "business", "negócio", "negocio", "workflow"},
	"config-exposicao":  {"misconfig", "config", "cors", "header", "logging", "supply chain", "supply-chain", "dependency confusion", "dependency-confusion", "cache poison", "cache deception", "web cache", "secret", "segredo", "integrity", "integridade", "exposto", "exposure", ".git", "backup"},
	"rede-infra":        {"portscan", "port scan", "porta", " smb", "snmp", " rpc", "nbt", " ftp", "telnet", "mongo", "redis", "mysql", "mssql", "postgres", "database", "netbios"},
	"binario":           {"use after free", "use-after-free", "uaf", "double free", "buffer overflow", "heap overflow", "stack overflow", "format string", "ropchain", "rop chain", "shellcode", "kernel", "pwn", "memory corruption", "corrupção de memória", "type confusion", "tcache", "kaslr", "smep", "qemu"},
	"posexploracao":     {"privesc", "privilege escalation", "escalon", "pivot", "persist", "kubernetes", "k8s", "container", "docker", "suid", "sudo"},
	"mobile":            {"mobile", "android", " ios", "apk", "ipa"},
	"recon":             {"recon", "enumera", "fingerprint", "subdomain", "vhost", "virtual host", "osint"},
}

// Classify devolve o domínio de um item a partir da categoria, tags e título.
// É determinístico e nunca falha: cai em "outros" quando nada casa.
func Classify(category string, tags []string, title string) string {
	cat := strings.ToLower(strings.TrimSpace(category))
	if cat != "" {
		if d, ok := catDomain[cat]; ok {
			return d
		}
		if strings.HasPrefix(cat, "ad-") {
			return "active-directory"
		}
	}
	hay := strings.ToLower(strings.Join(tags, " ") + " " + title)
	if strings.TrimSpace(hay) != "" {
		for _, d := range DomainOrder {
			if d == DomainOther {
				continue
			}
			for _, kw := range domainKeywords[d] {
				if kwMatch(hay, kw) {
					return d
				}
			}
		}
	}
	return DomainOther
}

// kwMatch casa a palavra-chave kw contra hay (já em minúsculas). Uma frase ou um
// token que embute separador (espaço ou ponto) casa por substring literal — já vem
// guardado. Um token ÚNICO exige fronteira de palavra à ESQUERDA: assim "sql" casa
// "sqli"/"sql injection" mas NÃO "mysql"/"mssql" (que o domínio rede-infra reivindica),
// sem quebrar os radicais que casam por prefixo ("authoriz", "kerber", "injeç").
func kwMatch(hay, kw string) bool {
	if kw == "" {
		return false
	}
	if strings.ContainsAny(kw, " .") {
		return strings.Contains(hay, kw)
	}
	for from := 0; ; {
		i := strings.Index(hay[from:], kw)
		if i < 0 {
			return false
		}
		i += from
		if i == 0 || !isWordByte(hay[i-1]) {
			return true
		}
		from = i + 1
	}
}

// NormalizeDomain mapeia um domínio vindo de FORA (ex.: informado pelo LLM na
// ferramenta knowledge) para um slug canônico de DomainOrder. Aceita o próprio slug,
// um sinônimo de categoria (sqli→injecao), o prefixo "ad-" e, por fim, tenta classificar
// por palavra-chave (mysql→rede-infra). Devolve "" quando não reconhece — para o chamador
// buscar SEM filtro, em vez de aplicar um filtro de domínio que casaria zero em silêncio.
func NormalizeDomain(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	for _, d := range DomainOrder {
		if s == d {
			return s
		}
	}
	if d, ok := catDomain[s]; ok {
		return d
	}
	if strings.HasPrefix(s, "ad-") {
		return "active-directory"
	}
	if d := Classify("", []string{s}, ""); d != DomainOther {
		return d
	}
	return ""
}

// classRow é o mínimo que o construtor do mapa precisa de cada item.
type classRow struct {
	category string
	tags     []string
	title    string
	enabled  bool
}

// buildClassMap monta o MAPA compacto para o prompt do planner: um bloco por domínio
// (os de maior nº de itens primeiro), com a contagem e até 6 sub-categorias cruas como
// pista, SEM listar os itens. O planner escolhe os domínios do alvo; o detalhe vem da
// ferramenta de busca.
func buildClassMap(header, tool string, rows []classRow) string {
	type agg struct {
		count int
		cats  map[string]int
	}
	by := map[string]*agg{}
	total := 0
	for _, r := range rows {
		if !r.enabled {
			continue
		}
		d := Classify(r.category, r.tags, r.title)
		a := by[d]
		if a == nil {
			a = &agg{cats: map[string]int{}}
			by[d] = a
		}
		a.count++
		total++
		if c := strings.ToLower(strings.TrimSpace(r.category)); c != "" {
			a.cats[c]++
		}
	}
	if total == 0 {
		return ""
	}
	rank := map[string]int{}
	for i, d := range DomainOrder {
		rank[d] = i
	}
	doms := make([]string, 0, len(by))
	for d := range by {
		doms = append(doms, d)
	}
	sort.SliceStable(doms, func(i, j int) bool {
		if by[doms[i]].count != by[doms[j]].count {
			return by[doms[i]].count > by[doms[j]].count
		}
		return rank[doms[i]] < rank[doms[j]]
	})
	var b strings.Builder
	b.WriteString(header)
	b.WriteString(" (" + strconv.Itoa(total) + " no total — NÃO estão listados aqui; escolha os domínios do alvo e puxe o detalhe com a ferramenta \"" + tool + "\" action=search, estreitando com domain=<slug>):\n")
	for _, d := range doms {
		a := by[d]
		b.WriteString("- " + d + " (" + strconv.Itoa(a.count) + ")")
		if subs := topCats(a.cats, 6); subs != "" {
			b.WriteString(": " + subs)
		}
		b.WriteString("\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func topCats(m map[string]int, n int) string {
	type kv struct {
		k string
		v int
	}
	arr := make([]kv, 0, len(m))
	for k, v := range m {
		arr = append(arr, kv{k, v})
	}
	sort.SliceStable(arr, func(i, j int) bool {
		if arr[i].v != arr[j].v {
			return arr[i].v > arr[j].v
		}
		return arr[i].k < arr[j].k
	})
	if n > 0 && len(arr) > n {
		arr = arr[:n]
	}
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		out = append(out, e.k)
	}
	return strings.Join(out, ", ")
}
