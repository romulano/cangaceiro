package agent

import (
	"context"
	"fmt"
	"strings"
	"time"

	"cangaceiro/store"
)

const integrationToolHint = `INTEGRAÇÕES (ferramenta "framework_intel") — sistemas externos consultados AO VIVO (ex.: auditoria do código-fonte do framework) que dizem quais vulnerabilidades de CÓDIGO afetam um framework/versão/linguagem/local de entrada.
- ASSIM QUE identificar o framework/linguagem do alvo (X-Powered-By, cookie laravel_session/XSRF-TOKEN, página de erro, composer.json/package.json/.env exposto, rota padrão), REGISTRE o fato com o nome e a versão (ex.: "laravel 13.48.0", "php 8.3.1") e chame framework_intel action=lookup framework=<nome> framework_version=<versão ou só a maior> (+ local=<onde você controla a entrada>).
- Cada item traz PRÉ-CONDIÇÃO (o que a aplicação precisa fazer para ficar exposta) e SINAL EXTERNO (como testar de fora). Leia o completo com action=get id=<id>, confira a pré-condição contra o que o alvo mostra e dispare o teste decisivo. Item de integração é PISTA forte, não achado: só vira finding com prova no alvo.
- Não sabe a versão? Descobrir a versão é um teste barato que estreita muito a lista — faça antes de testar item por item.`

const integrationToolHintZH = `集成(工具 "framework_intel")——外部系统(如框架源码审计)已发现的代码级漏洞,按框架/版本/语言/输入位置打标签。
- 一旦识别出目标的框架/语言(X-Powered-By、laravel_session cookie、错误页、暴露的 composer.json 等),先 record_fact 记录名称和版本,然后调用 framework_intel action=lookup framework=<名称> framework_version=<版本>。
- 每条有前置条件和外部信号;用 action=get id=<id> 读完整条目,核对前置条件后执行决定性测试。条目是线索,不是结论。`

// integrationEvidence junta TODO o texto de fatos e ativos da missão (sem o corte do
// resumo do planejador: o fingerprint costuma aparecer cedo e sairia da janela).
func (m *Mission) integrationEvidence() string {
	if m.Store == nil {
		return ""
	}
	task := m.Store.CurrentTask()
	var b strings.Builder
	for _, a := range m.Store.AssetsFor(task) {
		b.WriteString(a.Value)
		for k, v := range a.Meta {
			b.WriteString(" " + k + "=" + v)
		}
		b.WriteString("\n")
	}
	for _, f := range m.Store.FactsFor(task) {
		b.WriteString(f.Target + " " + f.Summary + " " + clipRunes(f.Detail, 600) + "\n")
	}
	return b.String()
}

func clipRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

const integrationPlannerItems = 8

// integrationDetectedBrief: quando os fatos já revelam um framework/linguagem que tem
// itens nas integrações, injeta no planejador a lista curta dos que casam com a versão
// detectada. É isso que faz o cangaceiro "pedir" as vulnerabilidades ao detectar o framework.
func (m *Mission) integrationDetectedBrief(ctx context.Context) string {
	if m.Integrations == nil || !m.Integrations.Active() {
		return ""
	}
	dets := m.Integrations.Detect(m.integrationEvidence())
	if len(dets) == 0 {
		return ""
	}
	var b strings.Builder
	for _, d := range dets {
		q := store.IntegrationQuery{}
		if d.Kind == "framework" {
			q.Framework, q.FrameworkVersion = d.Name, d.Version
		} else {
			q.Language, q.LanguageVersion = d.Name, d.Version
		}
		lctx, cancel := context.WithTimeout(ctx, 25*time.Second)
		hits, warns := m.Integrations.Lookup(lctx, q)
		cancel()
		m.noteIntegrationWarnings(warns)
		m.noteIntegrationDetection(d, len(hits))
		if len(hits) == 0 {
			fmt.Fprintf(&b, "\n== INTEGRAÇÃO: o alvo parece usar %s %s — nenhum item conhecido afeta essa versão. ==\n", d.Name, d.Version)
			continue
		}
		ver := d.Version
		if ver == "" {
			ver = "NÃO detectada — descobrir a versão estreita a lista; por ora valem todas"
		}
		fmt.Fprintf(&b, "\n== INTEGRAÇÃO: o alvo parece usar %s (versão: %s) — %d vulnerabilidade(s) de CÓDIGO conhecida(s) casam ==\n", d.Name, ver, len(hits))
		show := hits
		if len(show) > integrationPlannerItems {
			show = show[:integrationPlannerItems]
		}
		for _, it := range show {
			b.WriteString(it.ShortLine(160) + "\n")
		}
		if len(hits) > len(show) {
			fmt.Fprintf(&b, "(+%d — o worker vê todos com framework_intel action=lookup framework=%s)\n", len(hits)-len(show), d.Name)
		}
		b.WriteString("Transforme em hipótese SÓ os itens cuja pré-condição é plausível no que os fatos mostram (rotas, parâmetros, uploads, auth). No 'test' da hipótese cite o id do item — o worker lê o completo com framework_intel action=get id=<id>.\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// noteIntegrationWarnings avisa o operador UMA vez por falha distinta de integração.
func (m *Mission) noteIntegrationWarnings(warns []string) {
	for _, w := range warns {
		m.intMu.Lock()
		if m.intSeen == nil {
			m.intSeen = map[string]bool{}
		}
		seen := m.intSeen["warn|"+w]
		m.intSeen["warn|"+w] = true
		m.intMu.Unlock()
		if !seen {
			m.notef("\033[33m[integração] ⚠ %s\033[0m\n", w)
		}
	}
}

// noteIntegrationDetection avisa o operador UMA vez por (framework, versão, nº de itens).
func (m *Mission) noteIntegrationDetection(d store.Detection, n int) {
	key := fmt.Sprintf("%s|%s|%d", d.Name, d.Version, n)
	m.intMu.Lock()
	if m.intSeen == nil {
		m.intSeen = map[string]bool{}
	}
	seen := m.intSeen[key]
	m.intSeen[key] = true
	m.intMu.Unlock()
	if seen {
		return
	}
	v := d.Version
	if v == "" {
		v = "versão ?"
	}
	m.notef("\033[36m[integração]\033[0m %s %s detectado nos fatos — %d item(ns) de vulnerabilidade de código casam\n", d.Name, v, n)
}

// integrationForHyp: material recuperado para o worker quando a hipótese cita um
// framework/linguagem do catálogo (ou o id de um item).
func (m *Mission) integrationForHyp(ctx context.Context, query string) []string {
	if m.Integrations == nil || !m.Integrations.Active() {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, w := range strings.FieldsFunc(query, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r >= 'A' && r <= 'Z')
	}) {
		if len(w) < 6 || len(w) > 12 {
			continue
		}
		if it, ok := m.Integrations.Seen(w); ok && !seen[it.ID] {
			seen[it.ID] = true
			out = append(out, it.ShortLine(240))
		}
	}
	for _, d := range m.Integrations.Detect(query) {
		q := store.IntegrationQuery{Limit: 2, Text: query}
		if d.Kind == "framework" {
			q.Framework, q.FrameworkVersion = d.Name, d.Version
		} else {
			q.Language, q.LanguageVersion = d.Name, d.Version
		}
		lctx, cancel := context.WithTimeout(ctx, 25*time.Second)
		hits, warns := m.Integrations.Lookup(lctx, q)
		if len(hits) == 0 && len(warns) == 0 {
			q.Text = ""
			hits, warns = m.Integrations.Lookup(lctx, q)
		}
		cancel()
		m.noteIntegrationWarnings(warns)
		for _, it := range hits {
			if !seen[it.ID] {
				seen[it.ID] = true
				out = append(out, it.ShortLine(240))
			}
		}
	}
	if len(out) > 3 {
		out = out[:3]
	}
	return out
}
