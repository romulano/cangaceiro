// Package roe formaliza as REGRAS DE ENGAJAMENTO (Rules of Engagement) de um
// teste autorizado num arquivo roe.json, e as faz valer antes de cada ferramenta
// que toca o alvo:
//
//   - JANELAS autorizadas (time-window): fora do horário/dia permitido, aborta;
//   - RATE LIMIT: teto de requisições por host/minuto e global/minuto;
//   - CAMINHOS e PARÂMETROS excluídos: nunca tocar certas rotas/params;
//   - DATA-HANDLING e condição de ABORT: declarados e mostrados ao agente.
//
// É a formalização das exclusões por tarefa que já existiam, agora como política
// explícita e auditável. O escopo (allowlist de hosts) continua no guard/scope;
// o RoE acrescenta a dimensão de TEMPO, RITMO e exclusão fina de rota/param.
package roe

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// Window é uma janela autorizada. Days vazio = todos os dias. Start/End em
// "HH:MM" no fuso TZ (padrão Local). Fora de toda janela declarada, o RoE aborta.
type Window struct {
	Days  []string `json:"days,omitempty"` // mon,tue,wed,thu,fri,sat,sun (ou seg,ter,...)
	Start string   `json:"start"`          // "09:00"
	End   string   `json:"end"`            // "18:00"
	TZ    string   `json:"tz,omitempty"`   // ex.: "America/Sao_Paulo"
}

// RoE é a política carregada. Um *RoE nil é inerte (tudo permitido).
type RoE struct {
	Windows        []Window `json:"windows,omitempty"`
	RatePerHostMin int      `json:"rate_per_host_per_min,omitempty"`
	RateGlobalMin  int      `json:"rate_global_per_min,omitempty"`
	ExcludePaths   []string `json:"exclude_paths,omitempty"`
	ExcludeParams  []string `json:"exclude_params,omitempty"`
	DataHandling   string   `json:"data_handling,omitempty"`
	AbortCondition string   `json:"abort_condition,omitempty"`

	mu        sync.Mutex
	hostHits  map[string][]time.Time
	globalHit []time.Time
}

// Load lê roe.json. Se o arquivo não existe, devolve (nil, nil) — sem RoE.
func Load(path string) (*RoE, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var r RoE
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("roe.json inválido: %w", err)
	}
	r.hostHits = map[string][]time.Time{}
	return &r, nil
}

// Active diz se há alguma regra de fato.
func (r *RoE) Active() bool {
	if r == nil {
		return false
	}
	return len(r.Windows) > 0 || r.RatePerHostMin > 0 || r.RateGlobalMin > 0 ||
		len(r.ExcludePaths) > 0 || len(r.ExcludeParams) > 0
}

// Check decide se a chamada da ferramenta pode seguir AGORA. hosts são os alvos
// já classificados (de scope.ConnectTargets). Ao PERMITIR algo sujeito a rate
// limit, registra o hit (por isso Check deve ser o último portão). Devolve
// (false, motivo) para negar.
func (r *RoE) Check(now time.Time, tool, preview string, hosts []string) (bool, string) {
	if r == nil || !r.Active() {
		return true, ""
	}

	// 1) janela de tempo
	if len(r.Windows) > 0 && !r.inWindow(now) {
		return false, "fora da janela autorizada do RoE (time-window) — aborte e retome no horário permitido"
	}

	// 2) caminhos/parâmetros excluídos
	if reason := r.excluded(tool, preview); reason != "" {
		return false, reason
	}

	// 3) rate limit (conta só ao permitir)
	r.mu.Lock()
	defer r.mu.Unlock()
	cutoff := now.Add(-time.Minute)
	if r.RateGlobalMin > 0 {
		r.globalHit = prune(r.globalHit, cutoff)
		if len(r.globalHit) >= r.RateGlobalMin {
			return false, fmt.Sprintf("rate limit do RoE: teto global de %d req/min atingido — espere antes de continuar", r.RateGlobalMin)
		}
	}
	var host string
	if len(hosts) > 0 {
		host = hosts[0]
	}
	if r.RatePerHostMin > 0 && host != "" {
		r.hostHits[host] = prune(r.hostHits[host], cutoff)
		if len(r.hostHits[host]) >= r.RatePerHostMin {
			return false, fmt.Sprintf("rate limit do RoE: teto de %d req/min para %s atingido — espere antes de continuar", r.RatePerHostMin, host)
		}
	}
	// registra o hit
	if r.RateGlobalMin > 0 {
		r.globalHit = append(r.globalHit, now)
	}
	if r.RatePerHostMin > 0 && host != "" {
		r.hostHits[host] = append(r.hostHits[host], now)
	}
	return true, ""
}

func prune(ts []time.Time, cutoff time.Time) []time.Time {
	i := 0
	for i < len(ts) && ts[i].Before(cutoff) {
		i++
	}
	return ts[i:]
}

func (r *RoE) inWindow(now time.Time) bool {
	for _, w := range r.Windows {
		loc := time.Local
		if w.TZ != "" {
			if l, err := time.LoadLocation(w.TZ); err == nil {
				loc = l
			}
		}
		t := now.In(loc)
		if !dayMatches(w.Days, t.Weekday()) {
			continue
		}
		start, ok1 := parseHM(w.Start)
		end, ok2 := parseHM(w.End)
		if !ok1 || !ok2 {
			continue
		}
		mins := t.Hour()*60 + t.Minute()
		if start <= end {
			if mins >= start && mins <= end {
				return true
			}
		} else { // janela que cruza a meia-noite
			if mins >= start || mins <= end {
				return true
			}
		}
	}
	return false
}

func parseHM(s string) (int, bool) {
	s = strings.TrimSpace(s)
	var h, m int
	if _, err := fmt.Sscanf(s, "%d:%d", &h, &m); err != nil {
		return 0, false
	}
	if h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

var weekdayAliases = map[string]time.Weekday{
	"sun": time.Sunday, "dom": time.Sunday,
	"mon": time.Monday, "seg": time.Monday,
	"tue": time.Tuesday, "ter": time.Tuesday,
	"wed": time.Wednesday, "qua": time.Wednesday,
	"thu": time.Thursday, "qui": time.Thursday,
	"fri": time.Friday, "sex": time.Friday,
	"sat": time.Saturday, "sab": time.Saturday, "sáb": time.Saturday,
}

func dayMatches(days []string, wd time.Weekday) bool {
	if len(days) == 0 {
		return true
	}
	for _, d := range days {
		key := strings.ToLower(strings.TrimSpace(d))
		if len(key) > 3 {
			key = key[:3]
		}
		if w, ok := weekdayAliases[key]; ok && w == wd {
			return true
		}
	}
	return false
}

// excluded devolve o motivo se a chamada toca um caminho/parâmetro excluído.
func (r *RoE) excluded(tool, preview string) string {
	lowPrev := strings.ToLower(preview)

	// caminho: para http_request, confere o path da URL; para os demais, o preview inteiro.
	var path string
	if tool == "http_request" {
		var a struct {
			URL string `json:"url"`
		}
		if json.Unmarshal([]byte(preview), &a) == nil && a.URL != "" {
			if u, err := url.Parse(a.URL); err == nil {
				path = u.Path
			}
		}
	}
	for _, ex := range r.ExcludePaths {
		ex = strings.TrimSpace(ex)
		if ex == "" {
			continue
		}
		if path != "" && pathMatch(ex, path) {
			return "caminho excluído pelo RoE: " + ex + " (não tocar)"
		}
		// fallback: o caminho aparece no comando/preview
		if strings.Contains(lowPrev, strings.ToLower(strings.TrimSuffix(ex, "*"))) {
			return "caminho excluído pelo RoE aparece na chamada: " + ex + " (não tocar)"
		}
	}
	for _, p := range r.ExcludeParams {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if paramPresent(lowPrev, strings.ToLower(p)) {
			return "parâmetro excluído pelo RoE: " + p + " (não enviar/alterar)"
		}
	}
	return ""
}

// pathMatch casa um padrão de caminho contra o path. Sem '*': casa exato ou
// como prefixo de segmento (/a casa /a e /a/b). Com '*': glob sequencial, onde
// '*' casa qualquer trecho (ex.: /api/*/purge casa /api/v1/purge).
func pathMatch(pattern, path string) bool {
	if !strings.Contains(pattern, "*") {
		return path == pattern || strings.HasPrefix(path, pattern+"/")
	}
	return globMatch(pattern, path)
}

// globMatch casa um padrão com '*' (cada '*' = qualquer trecho) contra s.
func globMatch(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	// âncora inicial: se não começa com '*', o 1º trecho é prefixo
	if parts[0] != "" {
		if !strings.HasPrefix(s, parts[0]) {
			return false
		}
		s = s[len(parts[0]):]
	}
	// âncora final: se não termina com '*', o último trecho é sufixo
	last := parts[len(parts)-1]
	mid := parts[1 : len(parts)-1]
	if last != "" {
		if !strings.HasSuffix(s, last) {
			return false
		}
		s = s[:len(s)-len(last)]
	}
	// trechos do meio, em ordem
	for _, p := range mid {
		if p == "" {
			continue
		}
		i := strings.Index(s, p)
		if i < 0 {
			return false
		}
		s = s[i+len(p):]
	}
	return true
}

func paramPresent(prev, param string) bool {
	// heurística: param= , "param": , &param= , ?param=
	for _, pat := range []string{param + "=", `"` + param + `"`, "'" + param + "'"} {
		if strings.Contains(prev, pat) {
			return true
		}
	}
	return false
}

// Describe resume a política em texto, para o system prompt / exibição.
func (r *RoE) Describe() string {
	if r == nil || !r.Active() {
		return ""
	}
	var b strings.Builder
	b.WriteString("REGRAS DE ENGAJAMENTO (RoE) em vigor:")
	if len(r.Windows) > 0 {
		var ws []string
		for _, w := range r.Windows {
			d := "todos os dias"
			if len(w.Days) > 0 {
				d = strings.Join(w.Days, "/")
			}
			tz := w.TZ
			if tz == "" {
				tz = "local"
			}
			ws = append(ws, fmt.Sprintf("%s %s-%s (%s)", d, w.Start, w.End, tz))
		}
		fmt.Fprintf(&b, "\n- janelas autorizadas: %s (fora disso, ABORTE)", strings.Join(ws, "; "))
	}
	if r.RateGlobalMin > 0 {
		fmt.Fprintf(&b, "\n- rate global: ≤%d req/min", r.RateGlobalMin)
	}
	if r.RatePerHostMin > 0 {
		fmt.Fprintf(&b, "\n- rate por host: ≤%d req/min", r.RatePerHostMin)
	}
	if len(r.ExcludePaths) > 0 {
		fmt.Fprintf(&b, "\n- caminhos PROIBIDOS (não tocar): %s", strings.Join(r.ExcludePaths, ", "))
	}
	if len(r.ExcludeParams) > 0 {
		fmt.Fprintf(&b, "\n- parâmetros PROIBIDOS (não enviar/alterar): %s", strings.Join(r.ExcludeParams, ", "))
	}
	if r.DataHandling != "" {
		fmt.Fprintf(&b, "\n- tratamento de dados: %s", r.DataHandling)
	}
	if r.AbortCondition != "" {
		fmt.Fprintf(&b, "\n- condição de ABORT: %s", r.AbortCondition)
	}
	return b.String()
}
