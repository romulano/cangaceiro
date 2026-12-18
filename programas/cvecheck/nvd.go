package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

func consultarNVD(banner string) []Candidato {
	termo := termoDeBusca(banner)
	if termo == "" {
		return nil
	}
	u := "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=8&keywordSearch=" + url.QueryEscape(termo)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
	req.Header.Set("User-Agent", "cvecheck/"+version)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[i] NVD indisponível para %q: %v\n", termo, err)
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		fmt.Fprintf(os.Stderr, "[i] NVD respondeu HTTP %d para %q (rate-limit? tente sem -online ou espere)\n", resp.StatusCode, termo)
		return nil
	}

	var payload struct {
		Vulnerabilities []struct {
			CVE struct {
				ID           string `json:"id"`
				Descriptions []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"descriptions"`
				Metrics map[string][]struct {
					CVSSData struct {
						BaseScore    float64 `json:"baseScore"`
						BaseSeverity string  `json:"baseSeverity"`
					} `json:"cvssData"`
				} `json:"metrics"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil
	}

	var out []Candidato
	for _, v := range payload.Vulnerabilities {
		desc := ""
		for _, d := range v.CVE.Descriptions {
			if d.Lang == "en" {
				desc = d.Value
				break
			}
		}
		score, sevTxt := piorCVSS(v.CVE.Metrics)
		out = append(out, Candidato{
			CVE: v.CVE.ID, Produto: termo,
			Sev: mapearSev(sevTxt), Titulo: resumirDesc(desc),
			Detalhe: fmt.Sprintf("CVSS %.1f (%s)", score, sevTxt),
			Origem:  "NVD",
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Sev < out[j].Sev })
	return out
}

func termoDeBusca(banner string) string {
	var toks []string
	for _, t := range strings.Fields(normalizar(banner)) {
		if len(t) < 2 || stopwords[t] {
			continue
		}
		toks = append(toks, t)
		if len(toks) >= 3 {
			break
		}
	}
	return strings.Join(toks, " ")
}

func piorCVSS(metrics map[string][]struct {
	CVSSData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
}) (float64, string) {
	var score float64
	sev := "UNKNOWN"
	for _, arr := range metrics {
		for _, m := range arr {
			if m.CVSSData.BaseScore > score {
				score = m.CVSSData.BaseScore
				if m.CVSSData.BaseSeverity != "" {
					sev = m.CVSSData.BaseSeverity
				}
			}
		}
	}
	return score, sev
}

func mapearSev(nvd string) string {
	switch strings.ToUpper(nvd) {
	case "CRITICAL":
		return "crit"
	case "HIGH":
		return "high"
	case "MEDIUM":
		return "med"
	case "LOW":
		return "low"
	default:
		return "info"
	}
}

func resumirDesc(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 160 {
		s = s[:157] + "..."
	}
	return s
}
