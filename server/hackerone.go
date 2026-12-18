package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"cangaceiro/store"
)

const h1HacktivityURL = "https://api.hackerone.com/v1/hackers/hacktivity"

type h1Resp struct {
	Data  []h1Item `json:"data"`
	Links struct {
		Next string `json:"next"`
	} `json:"links"`
}

type h1Item struct {
	ID         int64 `json:"id"`
	Attributes struct {
		Title          string    `json:"title"`
		Substate       string    `json:"substate"`
		URL            string    `json:"url"`
		DisclosedAt    time.Time `json:"disclosed_at"`
		CVEIDs         []string  `json:"cve_ids"`
		CWE            string    `json:"cwe"`
		SeverityRating string    `json:"severity_rating"`
		Disclosed      bool      `json:"disclosed"`
	} `json:"attributes"`
	Relationships struct {
		ReportGeneratedContent struct {
			Data struct {
				Attributes struct {
					HacktivitySummary string `json:"hacktivity_summary"`
				} `json:"attributes"`
			} `json:"data"`
		} `json:"report_generated_content"`
		Program struct {
			Data struct {
				Attributes struct {
					Handle string `json:"handle"`
					Name   string `json:"name"`
				} `json:"attributes"`
			} `json:"data"`
		} `json:"program"`
	} `json:"relationships"`
}

func fetchHacktivity(ctx context.Context, pages, pageSize int) ([]h1Item, error) {
	if pages <= 0 {
		pages = 3
	}
	if pageSize <= 0 || pageSize > 100 {
		pageSize = 100
	}
	client := &http.Client{Timeout: 30 * time.Second}
	var out []h1Item
	for p := 1; p <= pages; p++ {
		u := fmt.Sprintf("%s?page%%5Bnumber%%5D=%d&page%%5Bsize%%5D=%d&sort=-latest_disclosable_activity_at", h1HacktivityURL, p, pageSize)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return out, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "cangaceiro-kb-updater/1.0")
		resp, err := client.Do(req)
		if err != nil {
			return out, err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return out, fmt.Errorf("hackerone HTTP %d", resp.StatusCode)
		}
		var r h1Resp
		err = json.NewDecoder(resp.Body).Decode(&r)
		resp.Body.Close()
		if err != nil {
			return out, fmt.Errorf("json hackerone: %w", err)
		}
		out = append(out, r.Data...)
		if len(r.Data) == 0 || r.Links.Next == "" {
			break
		}
		select {
		case <-ctx.Done():
			return out, ctx.Err()
		case <-time.After(400 * time.Millisecond):
		}
	}
	return out, nil
}

func cweCategory(cwe string) string {
	c := strings.ToLower(cwe)
	switch {
	case strings.Contains(c, "sql"):
		return "injection"
	case strings.Contains(c, "command") || strings.Contains(c, "code injection") || strings.Contains(c, "os "):
		return "injection"
	case strings.Contains(c, "cross-site scripting") || strings.Contains(c, "xss"):
		return "xss"
	case strings.Contains(c, "ssrf") || strings.Contains(c, "server-side request"):
		return "ssrf"
	case strings.Contains(c, "xxe") || strings.Contains(c, "xml external"):
		return "xxe"
	case strings.Contains(c, "deserial"):
		return "deserialization"
	case strings.Contains(c, "authentication") || strings.Contains(c, "credential") || strings.Contains(c, "session"):
		return "auth"
	case strings.Contains(c, "authorization") || strings.Contains(c, "access control") || strings.Contains(c, "privilege") || strings.Contains(c, "idor") || strings.Contains(c, "object reference"):
		return "access-control"
	case strings.Contains(c, "path traversal") || strings.Contains(c, "file inclusion") || strings.Contains(c, "directory"):
		return "lfi"
	case strings.Contains(c, "upload") || strings.Contains(c, "file type"):
		return "upload"
	case strings.Contains(c, "redirect"):
		return "redirect"
	case strings.Contains(c, "csrf") || strings.Contains(c, "request forgery"):
		return "csrf"
	case strings.Contains(c, "information") || strings.Contains(c, "exposure") || strings.Contains(c, "disclosure"):
		return "secrets"
	case strings.Contains(c, "business") || strings.Contains(c, "logic"):
		return "logic"
	case strings.Contains(c, "race"):
		return "logic"
	case strings.Contains(c, "template"):
		return "injection"
	default:
		return "web"
	}
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func sevRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func clip(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) > n {
		return strings.TrimSpace(s[:n]) + "…"
	}
	return s
}

func h1PatternFromGroup(cwe string, items []h1Item) store.Knowledge {
	sort.SliceStable(items, func(i, j int) bool {
		si := items[i].Relationships.ReportGeneratedContent.Data.Attributes.HacktivitySummary != ""
		sj := items[j].Relationships.ReportGeneratedContent.Data.Attributes.HacktivitySummary != ""
		if si != sj {
			return si
		}
		return sevRank(items[i].Attributes.SeverityRating) > sevRank(items[j].Attributes.SeverityRating)
	})
	maxSev := "info"
	for _, it := range items {
		if sevRank(it.Attributes.SeverityRating) > sevRank(maxSev) {
			maxSev = strings.ToLower(it.Attributes.SeverityRating)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Fraqueza vista em %d disclosure(s) público(s) recente(s) da HackerOne. Exemplos reais:\n", len(items))
	n := 0
	for _, it := range items {
		if n >= 4 {
			break
		}
		at := it.Attributes
		prog := it.Relationships.Program.Data.Attributes.Handle
		sum := it.Relationships.ReportGeneratedContent.Data.Attributes.HacktivitySummary
		fmt.Fprintf(&b, "- [%s/%s] %s", firstNonEmpty(prog, "?"), firstNonEmpty(at.SeverityRating, "?"), clip(at.Title, 140))
		if sum != "" {
			b.WriteString(" — " + clip(sum, 260))
		}
		if at.URL != "" {
			b.WriteString(" (" + at.URL + ")")
		}
		b.WriteString("\n")
		n++
	}
	tags := []string{"hackerone"}
	for _, w := range strings.Fields(strings.ToLower(cwe)) {
		if len(w) >= 3 && w != "generic" && w != "improper" && w != "the" {
			tags = append(tags, strings.Trim(w, "()-,"))
		}
	}
	title := strings.TrimSpace(cwe)
	if title == "" {
		title = "Padrão HackerOne"
	}
	return store.Knowledge{
		Title:     title,
		Category:  cweCategory(cwe),
		Tags:      tags,
		Trigger:   "superfície que casa com esta fraqueza (" + strings.ToLower(title) + ") — cruze com os fatos do alvo",
		Technique: strings.TrimRight(b.String(), "\n"),
		Severity:  maxSev,
		Source:    store.KnowledgeHackerOne,
		SourceURL: "https://hackerone.com/hacktivity",
	}
}

func (s *Server) RefreshKnowledgeFromHackerOne(ctx context.Context, pages int) (added, updated int, err error) {
	if s.Knowledge == nil {
		return 0, 0, fmt.Errorf("base de conhecimento indisponível")
	}
	items, err := fetchHacktivity(ctx, pages, 100)
	if len(items) == 0 {
		if err == nil {
			err = fmt.Errorf("nenhum disclosure retornado")
		}
		return 0, 0, err
	}
	byCWE := map[string][]h1Item{}
	var order []string
	for _, it := range items {
		if !it.Attributes.Disclosed {
			continue
		}
		cwe := strings.TrimSpace(it.Attributes.CWE)
		if cwe == "" || strings.EqualFold(cwe, "null") {
			continue
		}
		if _, ok := byCWE[cwe]; !ok {
			order = append(order, cwe)
		}
		byCWE[cwe] = append(byCWE[cwe], it)
	}
	sort.SliceStable(order, func(i, j int) bool { return len(byCWE[order[i]]) > len(byCWE[order[j]]) })
	const maxPatterns = 40
	for i, cwe := range order {
		if i >= maxPatterns {
			break
		}
		k := h1PatternFromGroup(cwe, byCWE[cwe])
		k.Enabled = true
		if _, isNew := s.Knowledge.AddOrUpdateByTitle(k); isNew {
			added++
		} else {
			updated++
		}
	}
	return added, updated, nil
}

var h1AutoOnce sync.Once

func (s *Server) StartKnowledgeAutoUpdate(every time.Duration) {
	if s.Knowledge == nil || every <= 0 {
		return
	}
	h1AutoOnce.Do(func() {
		go func() {
			time.Sleep(40 * time.Second)
			if s.hasHackerOneKnowledge() == false {
				s.runAutoRefresh("bootstrap")
			}
			t := time.NewTicker(every)
			defer t.Stop()
			for range t.C {
				s.runAutoRefresh("periódico")
			}
		}()
	})
}

func (s *Server) hasHackerOneKnowledge() bool {
	for _, k := range s.Knowledge.List() {
		if k.Source == store.KnowledgeHackerOne {
			return true
		}
	}
	return false
}

func (s *Server) runAutoRefresh(motivo string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	added, updated, err := s.RefreshKnowledgeFromHackerOne(ctx, 3)
	if err != nil {
		fmt.Fprintf(s.Hub, "\033[33m[conhecimento]\033[0m atualização (%s) da HackerOne falhou: %v\n", motivo, err)
		return
	}
	fmt.Fprintf(s.Hub, "\033[36m[conhecimento]\033[0m HackerOne (%s): %d padrão(ões) novo(s), %d atualizado(s).\n", motivo, added, updated)
}

func (s *Server) handleKnowledgeRefresh(w http.ResponseWriter, r *http.Request) {
	if s.Knowledge == nil {
		writeJSON(w, 503, map[string]string{"error": "base de conhecimento indisponível"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	go s.runAutoRefresh("manual")
	writeJSON(w, 202, map[string]string{"status": "atualizando a base a partir dos disclosures públicos da HackerOne (acompanhe no chat)"})
}
