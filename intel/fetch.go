package intel

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type Fetcher struct{ client *http.Client }

func NewFetcher() *Fetcher {
	return &Fetcher{client: &http.Client{Timeout: 25 * time.Second}}
}

const maxBody = 6 << 20

func (f *Fetcher) Fetch(ctx context.Context, src Source) ([]Item, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "cangaceiro-intel/1.0 (security-research)")
	req.Header.Set("Accept", "application/rss+xml, application/atom+xml, application/json, text/xml, */*")
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, err
	}
	kind := strings.ToLower(src.Kind)
	if kind == "" || kind == "auto" {
		kind = sniff(body, resp.Header.Get("Content-Type"))
	}
	var items []Item
	switch kind {
	case "rss", "atom", "xml":
		items = parseXMLFeed(body)
	case "json":
		items = parseJSON(body)
	default:
		items = parseHTML(string(body), src.URL)
	}
	if len(items) == 0 {
		items = parseHTML(string(body), src.URL)
	}
	for i := range items {
		items[i].Source = src.Name
		items[i].FetchedAt = nowISO()
		if len(src.Tags) > 0 {
			items[i].Tags = append(items[i].Tags, src.Tags...)
		}
		items[i].CVEs = ExtractCVEs(append([]string{items[i].Title, items[i].Summary, items[i].URL}, items[i].CVEs...)...)
	}
	return items, nil
}

func sniff(body []byte, ctype string) string {
	ct := strings.ToLower(ctype)
	if strings.Contains(ct, "json") {
		return "json"
	}
	if strings.Contains(ct, "xml") || strings.Contains(ct, "rss") || strings.Contains(ct, "atom") {
		return "xml"
	}
	t := strings.TrimSpace(string(body))
	if len(t) == 0 {
		return "html"
	}
	switch t[0] {
	case '{', '[':
		return "json"
	case '<':
		if strings.Contains(t[:min(400, len(t))], "<rss") || strings.Contains(t[:min(400, len(t))], "<feed") || strings.Contains(t[:min(400, len(t))], "<?xml") {
			return "xml"
		}
	}
	return "html"
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

type rssFeed struct {
	Channel struct {
		Items []struct {
			Title string `xml:"title"`
			Link  string `xml:"link"`
			Desc  string `xml:"description"`
			Date  string `xml:"pubDate"`
		} `xml:"item"`
	} `xml:"channel"`
}

type atomFeed struct {
	Entries []struct {
		Title string `xml:"title"`
		Links []struct {
			Href string `xml:"href,attr"`
			Rel  string `xml:"rel,attr"`
		} `xml:"link"`
		Summary string `xml:"summary"`
		Content string `xml:"content"`
		Updated string `xml:"updated"`
	} `xml:"entry"`
}

func safeURL(u string) string {
	u = strings.TrimSpace(u)
	lu := strings.ToLower(u)
	if strings.HasPrefix(lu, "http://") || strings.HasPrefix(lu, "https://") {
		return u
	}
	return ""
}

func parseXMLFeed(body []byte) []Item {
	var out []Item
	var r rssFeed
	if xml.Unmarshal(body, &r) == nil && len(r.Channel.Items) > 0 {
		for _, it := range r.Channel.Items {
			out = append(out, Item{Title: clean(it.Title), URL: safeURL(it.Link), Summary: trim(clean(it.Desc), 500), Published: strings.TrimSpace(it.Date)})
		}
		return out
	}
	var a atomFeed
	if xml.Unmarshal(body, &a) == nil && len(a.Entries) > 0 {
		for _, e := range a.Entries {
			link := ""
			for _, l := range e.Links {
				if l.Rel == "" || l.Rel == "alternate" {
					link = l.Href
					break
				}
			}
			if link == "" && len(e.Links) > 0 {
				link = e.Links[0].Href
			}
			sum := e.Summary
			if sum == "" {
				sum = e.Content
			}
			out = append(out, Item{Title: clean(e.Title), URL: safeURL(link), Summary: trim(clean(sum), 500), Published: strings.TrimSpace(e.Updated)})
		}
	}
	return out
}

func parseJSON(body []byte) []Item {
	var top any
	if json.Unmarshal(body, &top) != nil {
		return nil
	}
	arr := findArray(top)
	var out []Item
	for _, el := range arr {
		m, ok := el.(map[string]any)
		if !ok {
			continue
		}
		title := pick(m, "title", "name", "vulnerabilityName", "cveID", "id", "summary")
		url := pick(m, "url", "link", "href", "permalink")
		if url == "" {
			if refs, ok := m["references"].([]any); ok && len(refs) > 0 {
				if s, ok := refs[0].(string); ok {
					url = s
				}
			}
		}
		sum := pick(m, "shortDescription", "description", "summary", "details", "notes")
		pub := pick(m, "published", "pubDate", "date", "dateAdded", "updated", "modified")
		cve := pick(m, "cveID", "cveId", "cve_id", "cve", "CVE")
		if title == "" && sum == "" {
			continue
		}
		if title == "" {
			title = trim(sum, 90)
		}
		out = append(out, Item{Title: clean(title), URL: safeURL(url), Summary: trim(clean(sum), 500), Published: pub, CVEs: ExtractCVEs(cve)})
	}
	return out
}

func findArray(v any) []any {
	switch t := v.(type) {
	case []any:
		return t
	case map[string]any:
		for _, k := range []string{"vulnerabilities", "items", "data", "results", "entries", "advisories", "CVE_Items"} {
			if a, ok := t[k].([]any); ok {
				return a
			}
		}
		for _, val := range t {
			if a, ok := val.([]any); ok {
				return a
			}
		}
	}
	return nil
}

func pick(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return s
			}
		}
	}
	return ""
}

var (
	reAnchor = regexp.MustCompile(`(?is)<a\b[^>]*href="([^"]+)"[^>]*>(.*?)</a>`)
	reTag    = regexp.MustCompile(`(?s)<[^>]+>`)
	reTitle  = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
)

func parseHTML(body, baseURL string) []Item {
	seen := map[string]bool{}
	var out []Item
	for _, m := range reAnchor.FindAllStringSubmatch(body, -1) {
		href, text := m[1], clean(m[2])
		cv := ExtractCVEs(text, href)
		if len(cv) == 0 {
			continue
		}
		key := strings.Join(cv, ",")
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, Item{Title: firstNonEmpty(text, cv[0]), URL: absURL(href, baseURL)})
	}
	if len(out) > 0 {
		return out
	}
	txt := clean(reTag.ReplaceAllString(body, " "))
	pageTitle := ""
	if mt := reTitle.FindStringSubmatch(body); len(mt) == 2 {
		pageTitle = clean(mt[1])
	}
	for _, cv := range ExtractCVEs(txt) {
		if seen[cv] {
			continue
		}
		seen[cv] = true
		out = append(out, Item{Title: cv + firstNonEmpty(" — "+pageTitle, ""), URL: baseURL, Summary: trim(contextAround(txt, cv), 240)})
	}
	return out
}

func absURL(href, base string) string {
	href = strings.TrimSpace(href)
	if strings.HasPrefix(href, "http://") || strings.HasPrefix(href, "https://") {
		return href
	}
	if strings.HasPrefix(href, "/") {
		if i := strings.Index(base, "://"); i >= 0 {
			if j := strings.Index(base[i+3:], "/"); j >= 0 {
				return base[:i+3+j] + href
			}
			return base + href
		}
	}
	return href
}

func contextAround(text, needle string) string {
	i := strings.Index(text, needle)
	if i < 0 {
		return ""
	}
	a := i - 80
	if a < 0 {
		a = 0
	}
	b := i + 120
	if b > len(text) {
		b = len(text)
	}
	return strings.TrimSpace(text[a:b])
}

var ents = strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&#39;", "'", "&apos;", "'", "&nbsp;", " ")

func clean(s string) string {
	s = reTag.ReplaceAllString(s, " ")
	s = ents.Replace(s)
	return strings.Join(strings.Fields(s), " ")
}

func trim(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return strings.TrimSpace(s[:n]) + "…"
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func RefreshAll(ctx context.Context, st *Store, onProgress func(src Source, added int, err error)) int {
	f := NewFetcher()
	total := 0
	for _, src := range st.EnabledSources() {
		items, err := f.Fetch(ctx, src)
		if err != nil {
			st.MarkFetched(src.ID, "erro: "+err.Error(), 0)
			if onProgress != nil {
				onProgress(src, 0, err)
			}
			continue
		}
		added := st.SaveItems(items)
		st.MarkFetched(src.ID, fmt.Sprintf("ok: %d itens (%d novos)", len(items), added), added)
		total += added
		if onProgress != nil {
			onProgress(src, added, nil)
		}
	}
	return total
}

func RefreshOne(ctx context.Context, st *Store, id string) (int, error) {
	var target *Source
	for _, s := range st.Sources() {
		if s.ID == id {
			sc := s
			target = &sc
			break
		}
	}
	if target == nil {
		return 0, fmt.Errorf("fonte não encontrada")
	}
	items, err := NewFetcher().Fetch(ctx, *target)
	if err != nil {
		st.MarkFetched(id, "erro: "+err.Error(), 0)
		return 0, err
	}
	added := st.SaveItems(items)
	st.MarkFetched(id, fmt.Sprintf("ok: %d itens (%d novos)", len(items), added), added)
	return added, nil
}
