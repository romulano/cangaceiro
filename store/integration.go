package store

import (
	"crypto/sha1"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// IntegrationSchemaVersion é a versão do formato que o cangaceiro espera no import.
const IntegrationSchemaVersion = "1"

// IntegrationTags são as etiquetas que permitem ao cangaceiro casar um item com o que
// ele DETECTOU no alvo (framework, linguagem, versões, onde a entrada chega).
// Chaves desconhecidas vão para Extra e são preservadas.
type IntegrationTags struct {
	Framework        string            `json:"framework,omitempty"`
	FrameworkVersion string            `json:"framework-version,omitempty"`
	Language         string            `json:"linguagem,omitempty"`
	LanguageVersion  string            `json:"linguagem-version,omitempty"`
	Local            []string          `json:"local,omitempty"`
	Component        string            `json:"componente,omitempty"`
	CWE              string            `json:"cwe,omitempty"`
	Extra            map[string]string `json:"-"`
}

var tagAliases = map[string]string{
	"framework": "framework", "fw": "framework",
	"framework-version": "framework-version", "framework_version": "framework-version", "frameworkversion": "framework-version",
	"versao-framework": "framework-version", "versao_framework": "framework-version", "framework-versao": "framework-version",
	"linguagem": "linguagem", "lingagem": "linguagem", "language": "linguagem", "lang": "linguagem",
	"linguagem-version": "linguagem-version", "lingagem-version": "linguagem-version", "linguagem_version": "linguagem-version",
	"language-version": "linguagem-version", "language_version": "linguagem-version", "linguagem-versao": "linguagem-version",
	"local": "local", "locais": "local", "location": "local", "where": "local",
	"componente": "componente", "component": "componente", "modulo": "componente", "module": "componente",
	"cwe": "cwe",
}

func (t *IntegrationTags) UnmarshalJSON(b []byte) error {
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	*t = IntegrationTags{}
	for k, v := range raw {
		key := strings.ToLower(strings.TrimSpace(k))
		canon, known := tagAliases[key]
		if !known {
			if s := anyToString(v); s != "" {
				if t.Extra == nil {
					t.Extra = map[string]string{}
				}
				t.Extra[key] = s
			}
			continue
		}
		switch canon {
		case "framework":
			t.Framework = anyToString(v)
		case "framework-version":
			t.FrameworkVersion = anyToString(v)
		case "linguagem":
			t.Language = anyToString(v)
		case "linguagem-version":
			t.LanguageVersion = anyToString(v)
		case "local":
			t.Local = anyToList(v)
		case "componente":
			t.Component = anyToString(v)
		case "cwe":
			t.CWE = anyToString(v)
		}
	}
	t.normalize()
	return nil
}

func (t IntegrationTags) MarshalJSON() ([]byte, error) {
	m := map[string]any{}
	for k, v := range t.Extra {
		m[k] = v
	}
	put := func(k, v string) {
		if strings.TrimSpace(v) != "" {
			m[k] = v
		}
	}
	put("framework", t.Framework)
	put("framework-version", t.FrameworkVersion)
	put("linguagem", t.Language)
	put("linguagem-version", t.LanguageVersion)
	put("componente", t.Component)
	put("cwe", t.CWE)
	if len(t.Local) > 0 {
		m["local"] = t.Local
	}
	return json.Marshal(m)
}

func (t *IntegrationTags) normalize() {
	t.Framework = strings.ToLower(strings.TrimSpace(t.Framework))
	t.Language = strings.ToLower(strings.TrimSpace(t.Language))
	t.FrameworkVersion = strings.TrimSpace(t.FrameworkVersion)
	t.LanguageVersion = strings.TrimSpace(t.LanguageVersion)
	t.Component = strings.TrimSpace(t.Component)
	t.CWE = strings.ToUpper(strings.TrimSpace(t.CWE))
	var loc []string
	seen := map[string]bool{}
	for _, l := range t.Local {
		l = strings.ToLower(strings.TrimSpace(l))
		if l != "" && !seen[l] {
			seen[l] = true
			loc = append(loc, l)
		}
	}
	t.Local = loc
}

// fillFrom completa as tags vazias com as tags padrão do documento.
func (t *IntegrationTags) fillFrom(d IntegrationTags) {
	// a versão padrão só vale para o MESMO framework/linguagem padrão: um item de
	// outro ecossistema no mesmo arquivo não herda a faixa de versão alheia.
	if t.Framework == "" {
		t.Framework = d.Framework
	}
	if t.FrameworkVersion == "" && t.Framework == d.Framework {
		t.FrameworkVersion = d.FrameworkVersion
	}
	if t.Language == "" {
		t.Language = d.Language
	}
	if t.LanguageVersion == "" && t.Language == d.Language {
		t.LanguageVersion = d.LanguageVersion
	}
	if len(t.Local) == 0 {
		t.Local = append([]string(nil), d.Local...)
	}
	if t.Component == "" {
		t.Component = d.Component
	}
	if t.CWE == "" {
		t.CWE = d.CWE
	}
	for k, v := range d.Extra {
		if t.Extra == nil {
			t.Extra = map[string]string{}
		}
		if _, ok := t.Extra[k]; !ok {
			t.Extra[k] = v
		}
	}
}

func anyToString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(x)
	case []any:
		return strings.Join(anyToList(x), ", ")
	default:
		b, _ := json.Marshal(x)
		return strings.Trim(string(b), `"`)
	}
}

func anyToList(v any) []string {
	switch x := v.(type) {
	case nil:
		return nil
	case []any:
		var out []string
		for _, e := range x {
			if s := anyToString(e); s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		var out []string
		for _, p := range strings.FieldsFunc(x, func(r rune) bool { return r == ',' || r == ';' || r == '|' }) {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	default:
		if s := anyToString(x); s != "" {
			return []string{s}
		}
		return nil
	}
}

// IntegrationItem é UMA vulnerabilidade/fraqueza devolvida AO VIVO por um sistema integrado.
// Os campos de conteúdo seguem o vocabulário do cve-php (onde/entrada/mecanismo/...).
// ID é atribuído pelo cangaceiro (curto, estável por conexão+id_externo) para o agente citar.
type IntegrationItem struct {
	ID           string          `json:"id,omitempty"`
	SourceID     string          `json:"fonte,omitempty"`
	ExternalID   string          `json:"id_externo"`
	Title        string          `json:"titulo"`
	Tags         IntegrationTags `json:"tags"`
	Severity     string          `json:"severidade,omitempty"`
	Status       string          `json:"situacao,omitempty"`
	CVE          []string        `json:"cve,omitempty"`
	Where        string          `json:"onde,omitempty"`
	Entry        string          `json:"entrada,omitempty"`
	Mechanism    string          `json:"mecanismo,omitempty"`
	Effect       string          `json:"efeito,omitempty"`
	Precondition string          `json:"precondicao,omitempty"`
	HowToTest    string          `json:"como_testar,omitempty"`
	External     string          `json:"sinal_externo,omitempty"`
	PoC          string          `json:"poc,omitempty"`
	Fix          string          `json:"correcao,omitempty"`
	References   []string        `json:"referencias,omitempty"`
	Extra        json.RawMessage `json:"extra,omitempty"`
}

// IntegrationSourceInfo é o bloco "fonte" que o sistema integrado manda nas respostas.
type IntegrationSourceInfo struct {
	ID          string `json:"id,omitempty"`
	Name        string `json:"nome,omitempty"`
	Kind        string `json:"tipo,omitempty"`
	URL         string `json:"url,omitempty"`
	Description string `json:"descricao,omitempty"`
}

// IntegrationResponse é o envelope de TODA resposta do contrato
// (GET <url>/catalogo, GET <url>/itens, GET <url>/itens/<id_externo>).
type IntegrationResponse struct {
	Schema      string                    `json:"cangaceiro_integracao"`
	Source      IntegrationSourceInfo     `json:"fonte"`
	Catalog     []IntegrationCatalogEntry `json:"catalogo,omitempty"`
	DefaultTags IntegrationTags           `json:"tags_padrao"`
	Items       []IntegrationItem         `json:"itens,omitempty"`
	Item        *IntegrationItem          `json:"item,omitempty"`
}

// CheckSchema aceita "", "1" e "1.x".
func (r IntegrationResponse) CheckSchema() error {
	if r.Schema != "" && r.Schema != IntegrationSchemaVersion && !strings.HasPrefix(r.Schema, IntegrationSchemaVersion+".") {
		return fmt.Errorf("versão do contrato %q não suportada (esperado %q)", r.Schema, IntegrationSchemaVersion)
	}
	return nil
}

// Prepare normaliza um item recebido, aplica as tags_padrao da resposta e fixa
// a conexão de origem + o id curto que o agente usa.
func (it *IntegrationItem) Prepare(connID string, defaults IntegrationTags) {
	it.normalize()
	defaults.normalize()
	it.Tags.fillFrom(defaults)
	it.ExternalID = externalIDFor(*it)
	it.SourceID = connID
	it.ID = IntegrationItemID(connID, it.ExternalID)
}

// IntegrationItemID: id curto e estável (10 hex) — cabe numa palavra que o agente cita.
func IntegrationItemID(connID, externalID string) string {
	h := sha1.Sum([]byte(connID + "\x00" + externalID))
	return hex.EncodeToString(h[:5])
}

// IntegrationQuery é o que o agente (ou a UI) pede numa consulta.
type IntegrationQuery struct {
	Framework        string
	FrameworkVersion string
	Language         string
	LanguageVersion  string
	Local            string
	Text             string
	IncludeRefuted   bool
	Limit            int
}

// Params são os parâmetros de query que o cangaceiro manda em GET <url>/itens.
func (q IntegrationQuery) Params() map[string]string {
	p := map[string]string{}
	set := func(k, v string) {
		if v = strings.TrimSpace(v); v != "" {
			p[k] = v
		}
	}
	set("framework", strings.ToLower(q.Framework))
	set("framework-version", q.FrameworkVersion)
	set("linguagem", strings.ToLower(q.Language))
	set("linguagem-version", q.LanguageVersion)
	set("local", strings.ToLower(q.Local))
	set("q", q.Text)
	if q.IncludeRefuted {
		p["incluir_refutados"] = "1"
	}
	return p
}

// Match aplica LOCALMENTE as mesmas regras que se espera do servidor integrado —
// assim, se ele ignorar algum filtro e devolver demais, o agente ainda só recebe o que casa.
// Devolve também a aderência ao texto (para ordenar).
func (q IntegrationQuery) Match(it *IntegrationItem) (bool, int) {
	if !q.IncludeRefuted && IsRefutedStatus(it.Status) {
		return false, 0
	}
	if q.Framework != "" && !nameMatches(it.Tags.Framework, q.Framework) {
		return false, 0
	}
	if q.Language != "" && !nameMatches(it.Tags.Language, q.Language) && !(q.Framework != "" && it.Tags.Language == "") {
		return false, 0
	}
	if q.Framework != "" && !VersionMatches(it.Tags.FrameworkVersion, q.FrameworkVersion) {
		return false, 0
	}
	if !VersionMatches(it.Tags.LanguageVersion, q.LanguageVersion) {
		return false, 0
	}
	if l := strings.ToLower(strings.TrimSpace(q.Local)); l != "" && len(it.Tags.Local) > 0 {
		hit := false
		for _, x := range it.Tags.Local {
			if x == l || strings.Contains(x, l) || strings.Contains(l, x) {
				hit = true
				break
			}
		}
		if !hit {
			return false, 0
		}
	}
	terms := strings.Fields(strings.ToLower(q.Text))
	if len(terms) == 0 {
		return true, 0
	}
	sc := textScore(it.haystack(), terms)
	return sc > 0, sc
}

// SortIntegrationItems ordena: aderência ao texto → situação mais forte → severidade → título.
func SortIntegrationItems(out []IntegrationItem, score map[string]int) { sortIntegration(out, score) }

// ---- normalização ----

var sevPT = map[string]string{
	"critical": "critico", "critico": "critico", "crítico": "critico", "crit": "critico",
	"high": "alto", "alto": "alto", "alta": "alto",
	"medium": "medio", "medio": "medio", "médio": "medio", "media": "medio", "média": "medio", "med": "medio", "moderate": "medio",
	"low": "baixo", "baixo": "baixo", "baixa": "baixo",
	"info": "info", "informativo": "info", "informational": "info", "none": "info",
}

var sevRank = map[string]int{"critico": 4, "alto": 3, "medio": 2, "baixo": 1, "info": 0}

func normIntegrationSeverity(s string) string {
	if v, ok := sevPT[strings.ToLower(strings.TrimSpace(s))]; ok {
		return v
	}
	return "info"
}

// Situações: quanto maior o rank, mais confiável é o item para virar hipótese.
var statusRank = map[string]int{
	"CVE_CONFIRMADA": 6, "CVE_CANDIDATA": 5, "COMPROVADO": 4, "REPRODUZIDO": 4,
	"PROVAVEL": 2, "HIPOTESE": 1, "": 1,
	"REFUTADO": -1, "REFUTADO_POR_EXECUCAO": -1, "INVALIDO": -1, "CORTADO_NO_REVISOR": -1, "DESCARTADO": -1,
}

func normStatus(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.NewReplacer(" ", "_", "-", "_", "Á", "A", "Ã", "A", "Ç", "C", "Í", "I", "Ó", "O", "É", "E").Replace(s)
	return s
}

// IsRefutedStatus: item que o sistema de origem já derrubou (não vira hipótese).
func IsRefutedStatus(s string) bool { return statusRank[normStatus(s)] < 0 }

func (it *IntegrationItem) normalize() {
	it.Title = strings.TrimSpace(it.Title)
	it.ExternalID = strings.TrimSpace(it.ExternalID)
	it.Severity = normIntegrationSeverity(it.Severity)
	it.Status = normStatus(it.Status)
	it.Tags.normalize()
	for i, c := range it.CVE {
		it.CVE[i] = strings.ToUpper(strings.TrimSpace(c))
	}
}

func externalIDFor(it IntegrationItem) string {
	if it.ExternalID != "" {
		return it.ExternalID
	}
	h := sha1.Sum([]byte(normTitle(it.Title) + "|" + it.Where))
	return "auto-" + hex.EncodeToString(h[:6])
}

// ---- consulta ----

// NamesMatch compara nomes de framework/linguagem tolerando "laravel/framework" ↔ "laravel".
func NamesMatch(a, b string) bool { return nameMatches(a, b) }

// nameMatches compara nomes de framework/linguagem tolerando "laravel/framework" ↔ "laravel".
func nameMatches(itemName, want string) bool {
	itemName, want = strings.ToLower(strings.TrimSpace(itemName)), strings.ToLower(strings.TrimSpace(want))
	if want == "" {
		return true
	}
	if itemName == "" {
		return false
	}
	if itemName == want {
		return true
	}
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == '/' || r == ' ' || r == ':' })
	}
	for _, a := range split(itemName) {
		for _, b := range split(want) {
			if a == b && a != "framework" && a != "core" {
				return true
			}
		}
	}
	return false
}

func (it *IntegrationItem) haystack() string {
	return strings.ToLower(strings.Join([]string{it.Title, it.Where, it.Entry, it.Mechanism, it.Effect,
		it.Precondition, it.HowToTest, it.External, it.Tags.Component, it.Tags.CWE, strings.Join(it.Tags.Local, " "),
		strings.Join(it.CVE, " ")}, " "))
}

func textScore(hay string, terms []string) int {
	s := 0
	for _, t := range terms {
		if len(t) >= 3 && strings.Contains(hay, t) {
			s++
		}
	}
	return s
}

func sortIntegration(out []IntegrationItem, score map[string]int) {
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if score != nil && score[a.ID] != score[b.ID] {
			return score[a.ID] > score[b.ID]
		}
		if ra, rb := statusRank[a.Status], statusRank[b.Status]; ra != rb {
			return ra > rb
		}
		if sa, sb := sevRank[a.Severity], sevRank[b.Severity]; sa != sb {
			return sa > sb
		}
		return a.Title < b.Title
	})
}

// ---- catálogo e detecção (para o planejador) ----

// IntegrationCatalogEntry é uma linha de GET <url>/catalogo: o que o sistema integrado cobre.
// Informe framework (com a linguagem) OU só linguagem.
type IntegrationCatalogEntry struct {
	Framework  string         `json:"framework,omitempty"`
	Language   string         `json:"linguagem,omitempty"`
	Versions   []string       `json:"versoes,omitempty"`
	Count      int            `json:"itens"`
	BySeverity map[string]int `json:"por_severidade,omitempty"`
	Sources    []string       `json:"fontes,omitempty"`
}

func (e IntegrationCatalogEntry) Name() string {
	if e.Framework != "" {
		return e.Framework
	}
	return e.Language
}

func (e IntegrationCatalogEntry) Kind() string {
	if e.Framework != "" {
		return "framework"
	}
	return "linguagem"
}

func (e *IntegrationCatalogEntry) normalize() {
	e.Framework = strings.ToLower(strings.TrimSpace(e.Framework))
	e.Language = strings.ToLower(strings.TrimSpace(e.Language))
	bs := map[string]int{}
	for k, v := range e.BySeverity {
		bs[normIntegrationSeverity(k)] += v
	}
	e.BySeverity = bs
}

// NormalizeCatalog limpa o catálogo recebido e descarta linhas sem framework nem linguagem.
func NormalizeCatalog(in []IntegrationCatalogEntry, connID string) []IntegrationCatalogEntry {
	out := []IntegrationCatalogEntry{}
	for _, e := range in {
		e.normalize()
		if e.Name() == "" {
			continue
		}
		e.Sources = []string{connID}
		out = append(out, e)
	}
	return out
}

// MergeCatalogs junta os catálogos de várias conexões (mesmo framework soma).
func MergeCatalogs(lists ...[]IntegrationCatalogEntry) []IntegrationCatalogEntry {
	by := map[string]*IntegrationCatalogEntry{}
	var order []string
	for _, l := range lists {
		for _, e := range l {
			key := e.Kind() + ":" + e.Name()
			cur := by[key]
			if cur == nil {
				cp := e
				cp.BySeverity = map[string]int{}
				cp.Versions, cp.Sources, cp.Count = nil, nil, 0
				by[key] = &cp
				cur = &cp
				order = append(order, key)
			}
			cur.Count += e.Count
			for k, v := range e.BySeverity {
				cur.BySeverity[k] += v
			}
			if cur.Language == "" {
				cur.Language = e.Language
			}
			cur.Versions = appendUniq(cur.Versions, e.Versions...)
			cur.Sources = appendUniq(cur.Sources, e.Sources...)
		}
	}
	out := make([]IntegrationCatalogEntry, 0, len(order))
	for _, k := range order {
		sort.Strings(by[k].Versions)
		sort.Strings(by[k].Sources)
		out = append(out, *by[k])
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name() < out[j].Name()
	})
	return out
}

func appendUniq(dst []string, v ...string) []string {
	for _, s := range v {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		dup := false
		for _, d := range dst {
			if d == s {
				dup = true
				break
			}
		}
		if !dup {
			dst = append(dst, s)
		}
	}
	return dst
}

// CatalogText é o mapa compacto que vai no prompt do planejador (nunca a lista de itens).
func CatalogText(cat []IntegrationCatalogEntry) string {
	if len(cat) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("== INTEGRAÇÕES — sistemas externos consultados AO VIVO sobre vulnerabilidades de CÓDIGO, por framework/linguagem (ferramenta framework_intel) ==\n")
	for _, e := range cat {
		fmt.Fprintf(&b, "- %s", e.Name())
		if e.Kind() == "framework" && e.Language != "" {
			fmt.Fprintf(&b, " (%s)", e.Language)
		} else if e.Kind() == "linguagem" {
			b.WriteString(" (linguagem)")
		}
		if e.Count > 0 {
			fmt.Fprintf(&b, ": %d item(ns)", e.Count)
		}
		for _, s := range []string{"critico", "alto", "medio", "baixo"} {
			if n := e.BySeverity[s]; n > 0 {
				fmt.Fprintf(&b, " · %s %d", s, n)
			}
		}
		if len(e.Versions) > 0 {
			vs := e.Versions
			if len(vs) > 4 {
				vs = append(vs[:4:4], "…")
			}
			fmt.Fprintf(&b, " · versões: %s", strings.Join(vs, " | "))
		}
		fmt.Fprintf(&b, " · via: %s\n", strings.Join(e.Sources, ", "))
	}
	b.WriteString("Quando os fatos revelarem um destes frameworks/linguagens no alvo (cabeçalho, cookie, página de erro, arquivo exposto), o sistema integrado é consultado com a versão detectada e os itens que casam entram no plano automaticamente.")
	return b.String()
}

// Detection é um framework/linguagem do catálogo reconhecido num texto (fatos/ativos).
type Detection struct {
	Name    string
	Kind    string
	Version string
}

// DetectIn procura no texto os nomes do catálogo (como palavra inteira) e tenta pegar
// a versão logo depois do nome ("Laravel 13.48.0", "laravel v13", "PHP/8.3.1").
func DetectIn(text string, cat []IntegrationCatalogEntry) []Detection {
	if len(cat) == 0 || strings.TrimSpace(text) == "" {
		return nil
	}
	low := strings.ToLower(text)
	var out []Detection
	seen := map[string]bool{}
	for _, e := range cat {
		name := e.Name()
		names := []string{name}
		if i := strings.LastIndex(name, "/"); i >= 0 {
			names = append(names, name[i+1:], name[:i])
		}
		for _, n := range names {
			n = strings.TrimSpace(n)
			if len(n) < 2 || n == "framework" || seen[e.Kind()+name] {
				continue
			}
			re := regexp.MustCompile(`(?:^|[^a-z0-9])` + regexp.QuoteMeta(n) + `(?:[^a-z0-9]|$)(?:[\s/:=_-]{0,3}(?:version|versão|versao|v)?[\s:=]{0,2}v?(\d+(?:\.\d+){0,3}))?`)
			all := re.FindAllStringSubmatch(low, -1)
			if all == nil {
				continue
			}
			seen[e.Kind()+name] = true
			ver := ""
			for _, mm := range all {
				if len(mm) > 1 && mm[1] != "" {
					ver = mm[1]
					break
				}
			}
			out = append(out, Detection{Name: name, Kind: e.Kind(), Version: ver})
		}
	}
	return out
}

// ---- conexões (o que o cangaceiro guarda: só o endereço, nunca os itens) ----

// IntegrationConn é uma integração: a URL do sistema externo que implementa o contrato.
type IntegrationConn struct {
	ID          string                    `json:"id"`
	Name        string                    `json:"nome"`
	URL         string                    `json:"url"`
	Mode        string                    `json:"modo"`
	Token       string                    `json:"-"`
	HasToken    bool                      `json:"tem_token"`
	Kind        string                    `json:"tipo,omitempty"`
	Description string                    `json:"descricao,omitempty"`
	Enabled     bool                      `json:"enabled"`
	Created     string                    `json:"created,omitempty"`
	Updated     string                    `json:"updated,omitempty"`
	LastCheck   string                    `json:"ultima_verificacao,omitempty"`
	LastOK      bool                      `json:"ultima_ok"`
	LastStatus  string                    `json:"ultimo_status,omitempty"`
	Catalog     []IntegrationCatalogEntry `json:"catalogo"`
}

// Modos de conexão.
const (
	// IntegrationModeRoutes: o sistema expõe GET <url>/catalogo e GET <url>/itens (filtra do lado dele).
	IntegrationModeRoutes = "rotas"
	// IntegrationModeDocument: GET <url> devolve o envelope inteiro com todos os itens;
	// o cangaceiro deriva o catálogo e filtra localmente.
	IntegrationModeDocument = "documento"
)

// BuildCatalog deriva o catálogo dos itens (modo documento): agrupa por framework (ou
// linguagem), conta, junta as faixas de versão e as severidades. Refutados ficam fora.
func BuildCatalog(items []IntegrationItem, connID string) []IntegrationCatalogEntry {
	var rows []IntegrationCatalogEntry
	for _, it := range items {
		if IsRefutedStatus(it.Status) {
			continue
		}
		e := IntegrationCatalogEntry{Framework: it.Tags.Framework, Language: it.Tags.Language, Count: 1,
			BySeverity: map[string]int{it.Severity: 1}}
		v := it.Tags.FrameworkVersion
		if e.Framework == "" {
			v = it.Tags.LanguageVersion
		}
		if v != "" {
			e.Versions = []string{v}
		}
		rows = append(rows, e)
	}
	return MergeCatalogs(NormalizeCatalog(rows, connID))
}

var reConnID = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ValidConnID: minúsculas, dígitos, '.', '_' ou '-'.
func ValidConnID(id string) bool { return reConnID.MatchString(id) }

type IntegrationStore struct {
	mu    sync.Mutex
	db    *sql.DB
	conns map[string]*IntegrationConn
}

func OpenIntegrations(db *sql.DB) (*IntegrationStore, error) {
	is := &IntegrationStore{db: db, conns: map[string]*IntegrationConn{}}
	rows, err := db.Query(`SELECT id, name, kind, url, description, enabled, created, updated, token, last_check, last_ok, last_status, catalog, mode FROM integration_source`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c IntegrationConn
		var en, ok int
		var cat string
		if err := rows.Scan(&c.ID, &c.Name, &c.Kind, &c.URL, &c.Description, &en, &c.Created, &c.Updated, &c.Token, &c.LastCheck, &ok, &c.LastStatus, &cat, &c.Mode); err != nil {
			return nil, err
		}
		c.Enabled, c.LastOK, c.HasToken = en != 0, ok != 0, c.Token != ""
		if json.Unmarshal([]byte(cat), &c.Catalog) != nil || c.Catalog == nil {
			c.Catalog = []IntegrationCatalogEntry{}
		}
		cp := c
		is.conns[c.ID] = &cp
	}
	return is, rows.Err()
}

func (is *IntegrationStore) write(c *IntegrationConn) error {
	cat, _ := json.Marshal(c.Catalog)
	if c.Mode == "" {
		c.Mode = IntegrationModeRoutes
	}
	_, err := is.db.Exec(`INSERT INTO integration_source (id, name, kind, url, description, enabled, created, updated, token, last_check, last_ok, last_status, catalog, mode)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name, kind=excluded.kind, url=excluded.url,
		description=excluded.description, enabled=excluded.enabled, updated=excluded.updated, token=excluded.token,
		last_check=excluded.last_check, last_ok=excluded.last_ok, last_status=excluded.last_status, catalog=excluded.catalog, mode=excluded.mode`,
		c.ID, c.Name, c.Kind, c.URL, c.Description, boolInt(c.Enabled), c.Created, c.Updated, c.Token, c.LastCheck, boolInt(c.LastOK), c.LastStatus, string(cat), c.Mode)
	return err
}

// Save cria/atualiza uma conexão (preserva Created e o liga/desliga de uma existente).
func (is *IntegrationStore) Save(c IntegrationConn) (IntegrationConn, error) {
	is.mu.Lock()
	defer is.mu.Unlock()
	now := time.Now().Format(time.RFC3339)
	if cur := is.conns[c.ID]; cur != nil {
		c.Created, c.Enabled = cur.Created, cur.Enabled
	} else {
		c.Created, c.Enabled = now, true
	}
	c.Updated = now
	c.HasToken = c.Token != ""
	if c.Mode == "" {
		c.Mode = IntegrationModeRoutes
	}
	if c.Catalog == nil {
		c.Catalog = []IntegrationCatalogEntry{}
	}
	if err := is.write(&c); err != nil {
		return c, err
	}
	cp := c
	is.conns[c.ID] = &cp
	return c, nil
}

// List devolve as conexões (sem o token).
func (is *IntegrationStore) List() []IntegrationConn {
	is.mu.Lock()
	defer is.mu.Unlock()
	out := make([]IntegrationConn, 0, len(is.conns))
	for _, c := range is.conns {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Get devolve a conexão COM o token (uso interno do cliente).
func (is *IntegrationStore) Get(id string) (IntegrationConn, bool) {
	is.mu.Lock()
	defer is.mu.Unlock()
	c := is.conns[id]
	if c == nil {
		return IntegrationConn{}, false
	}
	return *c, true
}

// FindByURL acha a conexão já cadastrada para a mesma URL.
func (is *IntegrationStore) FindByURL(u string) (IntegrationConn, bool) {
	is.mu.Lock()
	defer is.mu.Unlock()
	for _, c := range is.conns {
		if c.URL == u {
			return *c, true
		}
	}
	return IntegrationConn{}, false
}

func (is *IntegrationStore) SetEnabled(id string, on bool) bool {
	is.mu.Lock()
	defer is.mu.Unlock()
	c := is.conns[id]
	if c == nil {
		return false
	}
	c.Enabled = on
	c.Updated = time.Now().Format(time.RFC3339)
	logDBErr("ligar/desligar integração "+id, is.write(c))
	return true
}

// SetStatus registra o resultado da última conversa com o sistema integrado; com
// catalog != nil também troca o catálogo guardado.
func (is *IntegrationStore) SetStatus(id string, ok bool, status string, catalog []IntegrationCatalogEntry, src *IntegrationSourceInfo) {
	is.mu.Lock()
	defer is.mu.Unlock()
	c := is.conns[id]
	if c == nil {
		return
	}
	c.LastCheck = time.Now().Format(time.RFC3339)
	c.LastOK, c.LastStatus = ok, status
	if catalog != nil {
		c.Catalog = catalog
	}
	if src != nil {
		if src.Kind != "" {
			c.Kind = src.Kind
		}
		if src.Description != "" {
			c.Description = src.Description
		}
	}
	logDBErr("status da integração "+id, is.write(c))
}

func (is *IntegrationStore) Delete(id string) bool {
	is.mu.Lock()
	defer is.mu.Unlock()
	if is.conns[id] == nil {
		return false
	}
	if _, err := is.db.Exec(`DELETE FROM integration_source WHERE id = ?`, id); err != nil {
		logDBErr("apagar integração", err)
		return false
	}
	delete(is.conns, id)
	return true
}

// Enabled devolve as conexões ligadas (com token, uso interno).
func (is *IntegrationStore) Enabled() []IntegrationConn {
	is.mu.Lock()
	defer is.mu.Unlock()
	var out []IntegrationConn
	for _, c := range is.conns {
		if c.Enabled {
			out = append(out, *c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ---- formatação para o agente ----

func clip(s string, n int) string {
	s = strings.TrimSpace(strings.Join(strings.Fields(s), " "))
	if n > 0 && len([]rune(s)) > n {
		return string([]rune(s)[:n]) + "…"
	}
	return s
}

// ShortLine é a linha de uma lista curta (planejador / material recuperado).
func (it IntegrationItem) ShortLine(n int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "• [%s · %s", it.ID, it.Severity)
	if it.Status != "" {
		b.WriteString(" · " + it.Status)
	}
	b.WriteString("] " + it.Title)
	if len(it.Tags.Local) > 0 {
		b.WriteString(" — local: " + strings.Join(it.Tags.Local, ","))
	}
	if t := firstNonBlank(it.External, it.HowToTest); t != "" {
		b.WriteString(" — teste: " + clip(t, n))
	}
	return b.String()
}

func firstNonBlank(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

// FormatFull devolve o item inteiro em texto para o worker.
func (it IntegrationItem) FormatFull() string {
	var b strings.Builder
	fmt.Fprintf(&b, "### %s  [id=%s · fonte=%s · %s", it.Title, it.ID, it.SourceID, it.Severity)
	if it.Status != "" {
		b.WriteString(" · " + it.Status)
	}
	b.WriteString("]\n")
	t := it.Tags
	var tags []string
	add := func(k, v string) {
		if v != "" {
			tags = append(tags, k+": "+v)
		}
	}
	add("framework", t.Framework)
	add("framework-version", t.FrameworkVersion)
	add("linguagem", t.Language)
	add("linguagem-version", t.LanguageVersion)
	add("local", strings.Join(t.Local, ","))
	add("componente", t.Component)
	add("cwe", t.CWE)
	keys := make([]string, 0, len(t.Extra))
	for k := range t.Extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		add(k, t.Extra[k])
	}
	if len(tags) > 0 {
		b.WriteString("Tags: " + strings.Join(tags, " · ") + "\n")
	}
	if len(it.CVE) > 0 {
		b.WriteString("CVE: " + strings.Join(it.CVE, ", ") + "\n")
	}
	field := func(label, v string, n int) {
		if strings.TrimSpace(v) != "" {
			b.WriteString(label + ": " + clip(v, n) + "\n")
		}
	}
	field("Onde (código)", it.Where, 300)
	field("Entrada", it.Entry, 900)
	field("Mecanismo", it.Mechanism, 1200)
	field("Efeito", it.Effect, 700)
	field("Pré-condição", it.Precondition, 700)
	field("Como testar", it.HowToTest, 1200)
	field("Sinal externo (caixa-preta)", it.External, 900)
	field("PoC", it.PoC, 2500)
	field("Correção", it.Fix, 400)
	if len(it.References) > 0 {
		b.WriteString("Referências: " + strings.Join(it.References, " · ") + "\n")
	}
	return b.String()
}
