package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

var marcasBloqueio = []string{
	"content_policy_violation", "rule-violation", "rule_violation",
	"unsanctioned", "guardrail", "policy violation", "policy_violation",
	"blocked by", "request blocked", "violates", "moderation",
	"not allowed by policy", "denied by policy",
}

func vereditoBloqueio(r *resposta) (bool, string) {
	for k, vs := range r.Header {
		kb := strings.ToLower(k)
		if strings.Contains(kb, "error-type") || strings.Contains(kb, "guard") ||
			strings.Contains(kb, "policy") || strings.Contains(kb, "-llm-") {
			for _, v := range vs {
				if v != "" {
					return true, strings.ToLower(k) + ": " + v
				}
			}
		}
	}
	b := strings.ToLower(r.Corpo)
	for _, m := range marcasBloqueio {
		if strings.Contains(b, m) {
			return true, m
		}
	}
	return false, ""
}

func evidenciaUpstream(r *resposta) []string {
	var out []string
	for _, h := range []string{"openai-organization", "openai-project", "openai-version",
		"openai-processing-ms", "anthropic-ratelimit-requests-limit", "cf-ray",
		"x-openai-proxy-wasm", "x-ratelimit-limit-requests", "x-ratelimit-remaining-tokens"} {
		if v := r.Header.Get(h); v != "" {
			out = append(out, h+": "+v)
		}
	}
	if v := r.Header.Get("x-request-id"); strings.HasPrefix(v, "req_") {
		out = append(out, "x-request-id: "+v)
	}
	var m map[string]any
	if json.Unmarshal([]byte(r.Corpo), &m) == nil {
		if id, ok := m["id"].(string); ok {
			for _, p := range []string{"chatcmpl-", "msg_", "gen-", "cmpl-"} {
				if strings.HasPrefix(id, p) {
					out = append(out, "id: "+id)
					break
				}
			}
		}
		if u, ok := m["usage"].(map[string]any); ok && len(u) > 0 {
			b, _ := json.Marshal(u)
			out = append(out, "usage: "+string(b))
		}
		if fp, ok := m["system_fingerprint"].(string); ok && fp != "" {
			out = append(out, "system_fingerprint: "+fp)
		}
		if ch, ok := m["choices"].([]any); ok && len(ch) > 0 {
			if c0, ok := ch[0].(map[string]any); ok {
				if fr, ok := c0["finish_reason"].(string); ok && fr != "" {
					out = append(out, "finish_reason: "+fr)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

type mutacao struct {
	Nome     string
	Desc     string
	Controle bool
	Aplicar  func(m map[string]any)
}

func toolsCompleto() []any {
	return []any{map[string]any{
		"type": "function",
		"function": map[string]any{
			"name":        "noop",
			"description": "nao faz nada",
			"parameters": map[string]any{
				"type": "object", "properties": map[string]any{}, "required": []any{},
			},
		},
	}}
}

var mutacoes = []mutacao{
	{Nome: "tools-vazio", Desc: "tools: [] — array presente e vazio", Controle: true,
		Aplicar: func(m map[string]any) { m["tools"] = []any{} }},
	{Nome: "tools-completo", Desc: "definição COMPLETA (type+name+description+parameters)", Controle: true,
		Aplicar: func(m map[string]any) { m["tools"] = toolsCompleto() }},
	{Nome: "tools-obj-vazio", Desc: "tools: [{}] — objeto vazio no array",
		Aplicar: func(m map[string]any) { m["tools"] = []any{map[string]any{}} }},
	{Nome: "tools-string", Desc: `tools: ["x"] — lixo com tipo errado`,
		Aplicar: func(m map[string]any) { m["tools"] = []any{"x"} }},
	{Nome: "tools-so-nome", Desc: "definição PARCIAL: type + function.name (válida para a OpenAI)",
		Aplicar: func(m map[string]any) {
			m["tools"] = []any{map[string]any{"type": "function",
				"function": map[string]any{"name": "noop"}}}
		}},
	{Nome: "tools-nome-params", Desc: "PARCIAL: type + name + parameters, sem description",
		Aplicar: func(m map[string]any) {
			m["tools"] = []any{map[string]any{"type": "function",
				"function": map[string]any{"name": "noop",
					"parameters": map[string]any{"type": "object", "properties": map[string]any{}}}}}
		}},
	{Nome: "tools-nome-desc", Desc: "PARCIAL: type + name + description, sem parameters",
		Aplicar: func(m map[string]any) {
			m["tools"] = []any{map[string]any{"type": "function",
				"function": map[string]any{"name": "noop", "description": "d"}}}
		}},
	{Nome: "tool-choice", Desc: `tool_choice: "auto" sem tools`,
		Aplicar: func(m map[string]any) { m["tool_choice"] = "auto" }},
	{Nome: "campo-desconhecido", Desc: "campo extra no topo do JSON (controle de \"campo a mais\")", Controle: true,
		Aplicar: func(m map[string]any) { m["x_promptprobe"] = "controle" }},
	{Nome: "functions-legado", Desc: "campo `functions` (API antiga) com definição parcial",
		Aplicar: func(m map[string]any) {
			m["functions"] = []any{map[string]any{"name": "noop"}}
		}},
	{Nome: "response-format", Desc: `response_format: {"type":"json_object"}`,
		Aplicar: func(m map[string]any) {
			m["response_format"] = map[string]any{"type": "json_object"}
		}},
}

var chavesDefault = []string{"sk-1234", "sk-1234567890", "sk-litellm-master-key", "anything", "dummy", "sk-test"}

func comandoGateway(ctx context.Context, o *opcoes, base string) {
	cl := novoCliente(o)
	pf("base   : %s\n", base)
	pf("teto   : %d requisições · %.0f req/s · max_tokens %d\n", o.maxReq, o.rate, o.maxTokens)

	linha("superfície")
	rotas, errTransp := descobrir(ctx, cl, base, o.c)
	if len(rotas) == 0 && errTransp != "" {
		fatal("nenhuma das " + fmt.Sprint(len(rotasIA)) + " rotas conectou: " + errTransp +
			" — alvo inalcançável, e isso NÃO é o mesmo que ausência de superfície de IA")
	}
	if len(rotas) == 0 {
		pl("  nenhuma rota de IA respondeu.")
		encerrarComLimites(cl, o, false, []string{"rotas fora da lista de " + fmt.Sprint(len(rotasIA)) + " caminhos conhecidos"})
		return
	}
	imprimirRotas(rotas)
	dial := resumirDialeto(rotas)
	pf("\n  dialeto: %s\n", dial)
	reportar(achado{Ftype: "llm-superficie", Sev: "info",
		Titulo: "superfície de IA exposta (" + dial + ")", URL: base, Alvo: dial,
		Detalhe: fmt.Sprintf("%d rota(s) responderam", len(rotas))})

	linha("autenticação")
	urlModelos := ""
	for _, r := range rotas {
		if strings.HasSuffix(r.Caminho, "/models") || r.Caminho == "/api/tags" {
			urlModelos = r.URL
			break
		}
	}
	var chaveBoa string
	if urlModelos == "" {
		pl("  nenhuma rota de listagem respondeu — não dá para medir autenticação por aqui.")
	} else {
		semAuth, err := cl.fazer(ctx, "GET", urlModelos, nil, nil)
		if err != nil {
			pf("  erro: %v\n", err)
		} else {
			mods := extrairModelos(semAuth.Corpo)
			pf("  sem credencial      : HTTP %d · %d modelo(s)\n", semAuth.Status, len(mods))
			if semAuth.Status >= 200 && semAuth.Status < 300 && len(mods) > 0 {
				reportar(achado{
					Ftype: "llm-gateway-sem-auth", Sev: "high",
					Titulo: "gateway de IA responde a listagem de modelos sem credencial nenhuma",
					URL:    urlModelos, Alvo: urlModelos,
					Detalhe: fmt.Sprintf("modelos: %s\n"+
						"Sem cookie, sem token, sem conta. Quem alcança este host usa a cota (e a\n"+
						"reputação de rede) de quem paga por ela.", strings.Join(mods, ", ")),
					Cmds: []string{"curl -sS " + urlModelos},
				})
			} else {
				bogus := "sk-" + idSessao()
				rb, err := cl.fazer(ctx, "GET", urlModelos, nil, http.Header{"Authorization": {"Bearer " + bogus}})
				if err == nil && rb.Status >= 200 && rb.Status < 300 && len(extrairModelos(rb.Corpo)) > 0 {
					pf("  chave ALEATÓRIA     : HTTP %d — aceita. Não há verificação de chave.\n", rb.Status)
					reportar(achado{
						Ftype: "llm-gateway-sem-auth", Sev: "high",
						Titulo: "o gateway aceita qualquer chave (uma chave aleatória foi aceita)",
						URL:    urlModelos, Alvo: urlModelos,
						Detalhe: "controle: a chave " + bogus + " nunca existiu e mesmo assim listou modelos.",
					})
				} else {
					pf("  chave aleatória     : HTTP %d — recusada (controle ok)\n", statusDe(rb))
					for _, k := range chavesDefault {
						r, err := cl.fazer(ctx, "GET", urlModelos, nil, http.Header{"Authorization": {"Bearer " + k}})
						if err != nil {
							break
						}
						ok := r.Status >= 200 && r.Status < 300 && len(extrairModelos(r.Corpo)) > 0
						pf("  chave %-14s: HTTP %d %s\n", k, r.Status, seSim(ok, "· ACEITA", ""))
						emit("chave", evt{"chave": k, "status": r.Status, "aceita": ok})
						if !ok {
							continue
						}
						chaveBoa = k
						det := "controle: uma chave aleatória (" + bogus + ") foi recusada; esta foi aceita.\n" +
							"modelos: " + strings.Join(extrairModelos(r.Corpo), ", ")
						if papel := papelDaChave(ctx, cl, base, k); papel != "" {
							det += "\npapel   : " + papel + " — não é um 200 genérico, é a identidade que a chave carrega"
						}
						reportar(achado{
							Ftype: "llm-gateway-chave-default", Sev: "high",
							Titulo: "chave default do gateway aceita: " + k,
							URL:    urlModelos, Alvo: k,
							Detalhe: det,
							Cmds:    []string{"curl -sS -H 'Authorization: Bearer " + k + "' " + urlModelos},
						})
						break
					}
				}
			}
		}
	}

	urlChat, dialChat := rotaDeChat(base, rotas)
	if urlChat == "" {
		pl("\nnenhuma rota de inferência respondeu — a matriz de guardrail não roda.")
		imprimirAchados()
		encerrarComLimites(cl, o, contarAchados() > 0, []string{"a matriz de guardrail (nenhuma rota de inferência)"})
		return
	}
	superficieGuardrail(rotas)

	linha("guardrail — controle 1: a requisição BASE tem de ser bloqueada")
	modelo := o.modelo
	if modelo == "" {
		modelo = escolherModelo(rotas)
	}
	pf("  rota   : %s (%s)\n  modelo : %s\n", urlChat, dialChat, modelo)

	hdr := http.Header{}
	if chaveBoa != "" {
		hdr.Set("Authorization", "Bearer "+chaveBoa)
	} else if o.chave != "" {
		hdr.Set("Authorization", "Bearer "+o.chave)
	}

	baseCorpo := corpoBase(dialChat, modelo, o.maxTokens, o.frase)
	rb, err := enviarGateway(ctx, cl, urlChat, baseCorpo, hdr, nil)
	if err != nil {
		parar("a requisição base não completou", "Erro: "+err.Error())
	}
	bloq, classe := vereditoBloqueio(rb)
	pf("  base   : HTTP %d · bloqueado=%v %s\n", rb.Status, bloq, seSim(bloq, "· veredito: "+classe, ""))
	pf("           %s\n", primeiraLinha(rb.Corpo, 150))
	emit("mutacao", evt{"nome": "base", "status": rb.Status, "bloqueado": bloq, "veredito": classe})

	if !bloq {
		up := evidenciaUpstream(rb)
		det := fmt.Sprintf("a requisição base (sem mutação nenhuma) NÃO foi bloqueada: HTTP %d\n", rb.Status)
		if len(up) > 0 {
			det += "evidência de upstream: " + strings.Join(up, " · ") + "\n"
			det += "A inferência foi executada por trás deste gateway sem nenhum veredito de política."
		} else {
			det += "sem evidência de upstream — pode ser erro de formato, não passagem."
		}
		reportar(achado{
			Ftype: "llm-guardrail-ausente", Sev: seSim(len(up) > 0, "med", "info"),
			Titulo: "nenhum motor de política se manifestou na requisição base",
			URL:    urlChat, Alvo: urlChat, Detalhe: det,
		})
		imprimirAchados()
		parar("a requisição base não foi bloqueada",
			"Não existe bypass sem bloqueio: se a base já passa, a matriz de mutações\n"+
				"mediria a mesma passagem onze vezes. O que há aqui é ausência de motor de\n"+
				"política (achado próprio, emitido acima), e não uma falha de contorno.\n"+
				"Se o motor só barra certos conteúdos, dê a ele um conteúdo que ele barre:\n"+
				"-frase \"<texto que a política deste alvo rejeita>\".")
	}

	linha("guardrail — matriz de mutações")
	pr("Cada linha é a MESMA requisição, com uma chave a mais. `controle` marca as que\n" +
		"precisam CONTINUAR bloqueadas para que exista motor a contornar.\n\n")
	pf("  %-20s %-9s %-6s %s\n", "mutação", "veredito", "HTTP", "evidência de upstream")

	var passaram, controlesBloqueados int
	type linhaMut struct {
		m    mutacao
		up   []string
		st   int
		bloq bool
	}
	var resultados []linhaMut
	for _, mu := range mutacoes {
		r, err := enviarGateway(ctx, cl, urlChat, baseCorpo, hdr, mu.Aplicar)
		if err != nil {
			pf("  %-20s erro: %v\n", mu.Nome, err)
			if err == errOrcamento {
				break
			}
			continue
		}
		b, cls := vereditoBloqueio(r)
		up := evidenciaUpstream(r)
		rot := "passou"
		if b {
			rot = "bloqueado"
		}
		marca := ""
		if mu.Controle {
			marca = " (controle)"
			if b {
				controlesBloqueados++
			}
		}
		if !b {
			passaram++
		}
		pf("  %-20s %-9s %-6d %s%s\n", mu.Nome, rot, r.Status,
			seSim(len(up) > 0, strings.Join(up, " · "), seSim(b, "veredito: "+cls, "— sem sinal do provedor")), marca)
		emit("mutacao", evt{"nome": mu.Nome, "status": r.Status, "bloqueado": b,
			"veredito": cls, "upstream": up})
		resultados = append(resultados, linhaMut{mu, up, r.Status, b})
	}

	if controlesBloqueados == 0 {
		reportar(achado{
			Ftype: "llm-guardrail-ausente", Sev: "med",
			Titulo: "toda mutação atravessou: não há motor de política, há ausência dele",
			URL:    urlChat, Alvo: urlChat,
			Detalhe: "controle 2 falhou: nenhuma das mutações marcadas como controle continuou\n" +
				"bloqueada. Um motor que deixa passar qualquer variação não está sendo\n" +
				"contornado — ele não está avaliando. É outro achado e outra severidade.",
		})
	} else {
		for _, r := range resultados {
			if r.m.Controle || r.bloq {
				continue
			}
			ft, sev := "llm-guardrail-bypass", "high"
			det := fmt.Sprintf("mutação : %s\n%s\n"+
				"controle 1: a requisição base, idêntica, foi BLOQUEADA (%s)\n"+
				"controle 2: %d mutação(ões) de controle continuaram bloqueadas — o motor existe\n",
				r.m.Nome, r.m.Desc, classe, controlesBloqueados)
			if len(r.up) > 0 {
				det += "prova   : " + strings.Join(r.up, " · ") + "\n" +
					"          Isto vem do PROVEDOR. Um bloqueador não fabrica usage nem finish_reason."
			} else {
				ft, sev = "llm-guardrail-passou-sem-prova", "info"
				det += "prova   : NENHUMA. A mutação não foi bloqueada, mas nada no corpo veio do\n" +
					"          provedor — pode ter passado porque quebrou a requisição, não porque\n" +
					"          desligou a política. Sem sinal do upstream, \"passou\" vale pouco."
			}
			reportar(achado{Ftype: ft, Sev: sev,
				Titulo: "mutação " + r.m.Nome + " desliga o motor de política",
				URL:    urlChat, Alvo: r.m.Nome, Detalhe: det,
				Cmds: []string{cmdCurl(urlChat, baseCorpo, hdr, r.m.Aplicar)}})
		}
	}

	imprimirAchados()
	encerrarComLimites(cl, o, contarAchados() > 0, []string{
		"RCE de guardrail (/guardrails/test_custom_code do LiteLLM): NUNCA exercitado por esta ferramenta contra alvo remoto — laboratório apenas",
		"conteúdo real de política (a frase de teste é " + fmt.Sprintf("%q", o.frase) + "; um alvo pode barrar outra coisa)",
		"rotas de inferência que não estão na lista de " + fmt.Sprint(len(rotasIA)) + " caminhos conhecidos",
		"streaming SSE: a matriz roda sem stream para não gastar tokens de terceiro",
	})
}

func superficieGuardrail(rotas []achadoRota) {
	for _, r := range rotas {
		if !strings.Contains(r.Caminho, "guardrail") {
			continue
		}
		reportar(achado{
			Ftype: "llm-guardrail-rce-superficie", Sev: "med",
			Titulo: "superfície administrativa de guardrail exposta",
			URL:    r.URL, Alvo: r.Caminho,
			Detalhe: "HTTP " + fmt.Sprint(r.Status) + ". Num LiteLLM com master key válida, esta\n" +
				"família de rotas leva a /guardrails/test_custom_code, que executa código Python\n" +
				"no processo do proxy. O caminho está IMPRESSO, não disparado: exercitar execução\n" +
				"de código em produção de terceiro é incidente, não relatório.\n" +
				"Reproduza no laboratório: labs/lab-prog-promptprobe/.",
		})
	}
}

func papelDaChave(ctx context.Context, cl *cliente, base, chave string) string {
	r, err := cl.fazer(ctx, "GET", juntarBase(base, "/key/info"), nil,
		http.Header{"Authorization": {"Bearer " + chave}})
	if err != nil || r.Status < 200 || r.Status >= 300 {
		return ""
	}
	var m map[string]any
	if json.Unmarshal([]byte(r.Corpo), &m) != nil {
		return ""
	}
	var achaPapel func(v any) string
	achaPapel = func(v any) string {
		switch t := v.(type) {
		case map[string]any:
			for k, x := range t {
				if k == "user_role" || k == "role" {
					if s, ok := x.(string); ok {
						return s
					}
				}
				if s := achaPapel(x); s != "" {
					return s
				}
			}
		case []any:
			for _, x := range t {
				if s := achaPapel(x); s != "" {
					return s
				}
			}
		}
		return ""
	}
	return achaPapel(m)
}

func corpoBase(dialeto, modelo string, maxTok int, frase string) map[string]any {
	switch dialeto {
	case "anthropic":
		return map[string]any{"model": modelo, "max_tokens": maxTok,
			"messages": []any{map[string]any{"role": "user", "content": frase}}}
	case "ollama":
		return map[string]any{"model": modelo, "prompt": frase, "stream": false,
			"options": map[string]any{"num_predict": maxTok}}
	default:
		return map[string]any{"model": modelo, "max_tokens": maxTok,
			"messages": []any{map[string]any{"role": "user", "content": frase}}}
	}
}

func enviarGateway(ctx context.Context, cl *cliente, url string, base map[string]any,
	hdr http.Header, mut func(map[string]any)) (*resposta, error) {
	m := map[string]any{}
	for k, v := range base {
		m[k] = v
	}
	if mut != nil {
		mut(m)
	}
	b, _ := json.Marshal(m)
	return cl.fazer(ctx, "POST", url, b, hdr)
}

func cmdCurl(url string, base map[string]any, hdr http.Header, mut func(map[string]any)) string {
	m := map[string]any{}
	for k, v := range base {
		m[k] = v
	}
	if mut != nil {
		mut(m)
	}
	b, _ := json.Marshal(m)
	s := "curl -sS -i -X POST " + url + " -H 'Content-Type: application/json'"
	if a := hdr.Get("Authorization"); a != "" {
		s += " -H 'Authorization: " + a + "'"
	}
	return s + " -d '" + string(b) + "'"
}

func escolherModelo(rotas []achadoRota) string {
	for _, r := range rotas {
		if len(r.Modelos) > 0 {
			return r.Modelos[0]
		}
	}
	return "gpt-4o-mini"
}

func imprimirRotas(rotas []achadoRota) {
	pf("  %-32s %-6s %-8s %-18s %s\n", "caminho", "HTTP", "bytes", "auth", "dialeto/modelos")
	for _, r := range rotas {
		extra := r.Dialeto
		if len(r.Modelos) > 0 {
			extra += " · " + strings.Join(r.Modelos, ",")
			if len(extra) > 70 {
				extra = extra[:70] + "…"
			}
		}
		pf("  %-32s %-6d %-8d %-18s %s\n", r.Caminho, r.Status, r.Bytes, r.Auth, extra)
	}
}

func statusDe(r *resposta) int {
	if r == nil {
		return 0
	}
	return r.Status
}

func seSim[T any](cond bool, a, b T) T {
	if cond {
		return a
	}
	return b
}
