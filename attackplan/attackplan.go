// Package attackplan faz PLANEJAMENTO DE CADEIA DE ATAQUE por consulta
// DETERMINÍSTICA ao grafo (capacidades + ativos + achados), em vez de depender
// de "o modelo lembrar" o próximo passo.
//
// A ideia: o planejador reordena hipóteses por prompt; isto acrescenta um
// cálculo fixo em cima do que JÁ foi provado. Dado o conjunto de capacidades
// confirmadas (record_capability), os ativos descobertos e os achados, ele:
//
//   - monta uma visão de ALCANCE (o que já dá para tocar: externo, interno via
//     pivô/SSRF, autenticado via credencial/token);
//   - para cada capacidade, deriva os PRÓXIMOS OBJETIVOS típicos daquela
//     primitiva, ancorando em ativos reais quando existem;
//   - aponta a SUPERFÍCIE ainda não explorada (serviços/endpoints sem capacidade
//     associada) como sondagens candidatas;
//   - ranqueia tudo por proximidade ao objetivo da missão.
//
// É puro (sem store): recebe as fatias e devolve o plano. Determinístico — o
// mesmo grafo sempre gera o mesmo plano.
package attackplan

import (
	"net"
	"sort"
	"strings"

	"cangaceiro/store"
)

// Move é um próximo passo sugerido pela cadeia.
type Move struct {
	Objective string `json:"objective"` // o que fazer a seguir
	Basis     string `json:"basis"`     // em que capacidade/ativo se apoia
	Kind      string `json:"kind"`      // categoria da origem
	Score     int    `json:"score"`     // ranque (maior = mais perto do objetivo)
}

// Reach resume o que já é alcançável.
type Reach struct {
	External      []string `json:"external,omitempty"`      // hosts/serviços/endpoints externos vistos
	InternalVia   []string `json:"internal_via,omitempty"`  // pivôs que abrem a rede interna
	Authenticated []string `json:"authenticated,omitempty"` // meios de autenticar (cred/token)
}

// Plan é o resultado.
type Plan struct {
	Goal  string   `json:"goal,omitempty"`
	Reach Reach    `json:"reach"`
	Moves []Move   `json:"moves"`
	Notes []string `json:"notes,omitempty"`
}

// objetivos típicos por tipo de primitiva, com um peso base (proximidade ao
// objetivo de capturar flag/segredo/escalar).
var kindPlaybook = map[string][]struct {
	tmpl  string
	score int
}{
	"rce": {
		{"usar a execução de comando para LER a flag/segredo diretamente (cat da flag, variáveis de ambiente, arquivos de config)", 100},
		{"escalar privilégio local a partir da execução (sudo -l, SUID, capabilities, cron, pspy)", 85},
		{"estabelecer persistência mínima e PIVOTAR para a rede interna a partir deste host", 70},
	},
	"foothold": {
		{"consolidar o foothold e LER a flag/segredo alvo no host", 95},
		{"enumerar e escalar privilégio local (sudo -l, SUID, cron, kernel)", 82},
		{"pivotar para serviços internos alcançáveis deste host", 68},
	},
	"sqli": {
		{"extrair credenciais/segredos da base via a injeção (tabelas de usuários, hashes, tokens)", 88},
		{"usar as credenciais extraídas para AUTENTICAR nos serviços com login", 78},
		{"ler arquivos do servidor via a injeção (LOAD_FILE/INTO OUTFILE) se o privilégio permitir", 60},
	},
	"leak": {
		{"usar o segredo/credencial vazado para autenticar e alcançar o objetivo", 80},
		{"pivotar com o dado vazado (chave de API, token, config) para o próximo serviço", 65},
	},
	"ssrf": {
		{"alcançar os serviços INTERNOS a partir do SSRF e enumerar o que só é visível de dentro", 75},
		{"ler metadata de nuvem via SSRF (169.254.169.254) para credenciais temporárias", 72},
		{"transformar o SSRF em leitura/execução (gopher, redis, protocolos internos) se aplicável", 60},
	},
	"authz-bypass": {
		{"acessar os recursos/endpoints de OUTRO usuário/admin explorando o bypass (iterar ids/papéis)", 80},
		{"assumir uma conta privilegiada e usar seus poderes para o objetivo", 72},
	},
	"token-forge": {
		{"forjar um token de ADMIN e acessar os endpoints autenticados privilegiados", 82},
		{"usar o token forjado para a ação que leva ao objetivo (ler segredo, mudar estado)", 70},
	},
	"upload": {
		{"subir uma webshell pelo upload e obter execução de comando (RCE)", 90},
		{"sobrescrever um arquivo sensível via o upload para desviar o fluxo", 65},
	},
	"xss": {
		{"roubar a sessão do admin/vítima via o XSS e assumir a conta", 70},
		{"executar uma ação privilegiada como a vítima (CSRF via XSS)", 62},
	},
	"deserialization": {
		{"encadear a desserialização para execução de comando (gadget chain) e ler a flag", 92},
	},
	"lfi": {
		{"ler arquivos sensíveis via o LFI (config com segredos, chaves, /etc/passwd, logs)", 78},
		{"escalar o LFI para execução (log poisoning, wrappers php://) se possível", 68},
	},
}

// Build calcula o plano. goal é o objetivo da missão (texto livre) e inflaciona
// moves cujo objetivo casa com palavras do goal.
func Build(goal string, assets []store.Asset, caps []store.Capability, findings []store.Finding, facts []store.Fact) Plan {
	p := Plan{Goal: strings.TrimSpace(goal)}

	byType := map[string][]store.Asset{}
	for _, a := range assets {
		byType[strings.ToLower(a.Type)] = append(byType[strings.ToLower(a.Type)], a)
	}

	// ---- alcance ----
	seenExt := map[string]bool{}
	addExt := func(v string) {
		if v != "" && !seenExt[v] {
			seenExt[v] = true
			p.Reach.External = append(p.Reach.External, v)
		}
	}
	for _, a := range byType["host"] {
		addExt(a.Value)
	}
	for _, a := range byType["service"] {
		addExt(a.Value)
	}
	for _, a := range byType["endpoint"] {
		addExt(a.Value)
	}
	for _, c := range caps {
		switch strings.ToLower(c.Kind) {
		case "ssrf":
			p.Reach.InternalVia = append(p.Reach.InternalVia, "SSRF em "+orDash(c.Target))
		case "rce", "foothold":
			p.Reach.InternalVia = append(p.Reach.InternalVia, "pivô por "+c.Kind+" em "+orDash(c.Target))
		case "token-forge":
			p.Reach.Authenticated = append(p.Reach.Authenticated, "token forjável em "+orDash(c.Target))
		}
	}
	for _, a := range byType["cred"] {
		p.Reach.Authenticated = append(p.Reach.Authenticated, "credencial "+a.Value)
	}

	// ---- moves a partir das capacidades confirmadas ----
	goalWords := words(goal)
	loginEndpoints := loginLike(byType["endpoint"])
	internalHosts := internalLike(byType["host"])

	for _, c := range caps {
		kind := strings.ToLower(c.Kind)
		for _, step := range kindPlaybook[kind] {
			obj := step.tmpl
			basis := c.Kind + " em " + orDash(c.Target)
			if c.Summary != "" {
				basis += " (" + trim(c.Summary, 80) + ")"
			}
			score := step.score
			// ancoragem em ativos reais sobe o ranque
			if kind == "sqli" && strings.Contains(obj, "AUTENTICAR") && len(loginEndpoints) > 0 {
				obj += " — alvos: " + strings.Join(loginEndpoints, ", ")
				score += 5
			}
			if kind == "ssrf" && strings.Contains(obj, "INTERNOS") && len(internalHosts) > 0 {
				obj += " — internos vistos: " + strings.Join(internalHosts, ", ")
				score += 5
			}
			if matchesGoal(obj, goalWords) {
				score += 15
			}
			p.Moves = append(p.Moves, Move{Objective: obj, Basis: basis, Kind: c.Kind, Score: score})
		}
	}

	// ---- superfície não explorada ----
	exploited := map[string]bool{}
	for _, c := range caps {
		if c.Target != "" {
			exploited[c.Target] = true
		}
	}
	for _, f := range findings {
		if f.Target != "" {
			exploited[f.Target] = true
		}
	}
	for _, a := range byType["service"] {
		if exploited[a.Value] {
			continue
		}
		prod := a.Meta["product"]
		ver := a.Meta["version"]
		if prod != "" {
			obj := "checar CVE/exploit conhecido de " + strings.TrimSpace(prod+" "+ver) + " em " + a.Value + " (web_search + cvecheck, depois disparar)"
			p.Moves = append(p.Moves, Move{Objective: obj, Basis: "serviço versionado não explorado", Kind: "surface", Score: 50})
		} else {
			p.Moves = append(p.Moves, Move{Objective: "enumerar e sondar o serviço " + a.Value + " (ainda sem capacidade associada)", Basis: "serviço não explorado", Kind: "surface", Score: 35})
		}
	}
	unexpEndpoints := 0
	for _, a := range byType["endpoint"] {
		if !exploited[a.Value] {
			unexpEndpoints++
		}
	}
	if unexpEndpoints > 0 {
		p.Moves = append(p.Moves, Move{Objective: "testar os endpoints descobertos ainda não explorados (OWASP: authz, injeção, SSRF) — iterar identidades/ids", Basis: "endpoints não explorados", Kind: "surface", Score: 40})
	}

	sort.SliceStable(p.Moves, func(i, j int) bool { return p.Moves[i].Score > p.Moves[j].Score })

	// ---- notas ----
	if len(caps) == 0 {
		p.Notes = append(p.Notes, "nenhuma capacidade confirmada ainda — a cadeia se apoia só na superfície descoberta; prove uma primitiva (record_capability) para o plano encadear em cima dela")
	}
	if len(assets) == 0 {
		p.Notes = append(p.Notes, "grafo de ativos vazio — ingira o recon (ingest_scan) ou registre ativos (add_asset) para o planejamento ter de onde partir")
	}
	return p
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(alvo não anotado)"
	}
	return s
}

func trim(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func words(s string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r < 128
	}) {
		if len(w) >= 4 {
			out[w] = true
		}
	}
	return out
}

func matchesGoal(obj string, goalWords map[string]bool) bool {
	if len(goalWords) == 0 {
		return false
	}
	lo := strings.ToLower(obj)
	for w := range goalWords {
		if strings.Contains(lo, w) {
			return true
		}
	}
	return false
}

func loginLike(eps []store.Asset) []string {
	var out []string
	for _, a := range eps {
		lo := strings.ToLower(a.Value)
		if strings.Contains(lo, "login") || strings.Contains(lo, "auth") || strings.Contains(lo, "signin") || strings.Contains(lo, "admin") || strings.Contains(lo, "session") || strings.Contains(lo, "token") {
			out = append(out, a.Value)
		}
	}
	return capList(out, 5)
}

func internalLike(hosts []store.Asset) []string {
	var out []string
	for _, a := range hosts {
		if isPrivate(a.Value) {
			out = append(out, a.Value)
		}
	}
	return capList(out, 5)
}

// privateCIDRs: faixas RFC 1918/loopback/link-local (v4 e v6). Usar CIDR em vez
// de prefixo de string evita o falso-positivo do antigo "172.2" (que também
// pegava IPs PÚBLICOS 172.2.x e 172.200–172.255, fora da faixa privada
// 172.16.0.0/12).
var privateCIDRs = func() []*net.IPNet {
	nets := make([]*net.IPNet, 0, 8)
	for _, c := range []string{
		"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
		"127.0.0.0/8", "169.254.0.0/16",
		"::1/128", "fc00::/7", "fe80::/10",
	} {
		if _, n, err := net.ParseCIDR(c); err == nil {
			nets = append(nets, n)
		}
	}
	return nets
}()

func isPrivate(h string) bool {
	if strings.Contains(h, ".internal") || strings.Contains(h, ".local") {
		return true
	}
	ip := net.ParseIP(strings.TrimSpace(h))
	if ip == nil {
		return false
	}
	for _, n := range privateCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func capList(s []string, n int) []string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
