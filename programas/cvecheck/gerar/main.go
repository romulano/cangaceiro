package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	kevURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	fonte  = "CISA Known Exploited Vulnerabilities Catalog"
)

type Entrada struct {
	CVE     string   `json:"cve"`
	Vendor  string   `json:"vendor"`
	Product string   `json:"product"`
	Nome    string   `json:"nome"`
	Resumo  string   `json:"resumo"`
	Ransom  bool     `json:"ransom"`
	CWEs    []string `json:"cwes,omitempty"`
	Desde   string   `json:"desde"`
}

type Dataset struct {
	Fonte    string    `json:"fonte"`
	Versao   string    `json:"versao_catalogo"`
	GeradoEm string    `json:"gerado_em"`
	Entradas []Entrada `json:"entradas"`
}

func main() {
	in := flag.String("in", "", "usa um JSON local do KEV em vez de baixar")
	out := flag.String("o", "kev.json", "arquivo de saída")
	flag.Parse()

	raw, err := coletar(*in)
	if err != nil {
		morrer("%v", err)
	}

	var cru struct {
		CatalogVersion  string `json:"catalogVersion"`
		Count           int    `json:"count"`
		Vulnerabilities []struct {
			CveID             string   `json:"cveID"`
			VendorProject     string   `json:"vendorProject"`
			Product           string   `json:"product"`
			VulnerabilityName string   `json:"vulnerabilityName"`
			ShortDescription  string   `json:"shortDescription"`
			DateAdded         string   `json:"dateAdded"`
			Ransomware        string   `json:"knownRansomwareCampaignUse"`
			CWEs              []string `json:"cwes"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(raw, &cru); err != nil {
		morrer("JSON do KEV inválido: %v", err)
	}
	if len(cru.Vulnerabilities) < 1000 {
		morrer("só %d entradas no KEV — feed truncado ou mudou de formato?", len(cru.Vulnerabilities))
	}

	ds := Dataset{
		Fonte: fonte, Versao: cru.CatalogVersion,
		GeradoEm: time.Now().UTC().Format("2006-01-02"),
	}
	for _, v := range cru.Vulnerabilities {
		ds.Entradas = append(ds.Entradas, Entrada{
			CVE: v.CveID, Vendor: v.VendorProject, Product: v.Product,
			Nome: v.VulnerabilityName, Resumo: resumir(v.ShortDescription),
			Ransom: strings.EqualFold(v.Ransomware, "Known"),
			CWEs:   v.CWEs, Desde: v.DateAdded,
		})
	}
	sort.SliceStable(ds.Entradas, func(i, j int) bool { return ds.Entradas[i].Desde > ds.Entradas[j].Desde })

	blob, err := json.Marshal(ds)
	if err != nil {
		morrer("serializando: %v", err)
	}
	if err := os.WriteFile(*out, append(blob, '\n'), 0o644); err != nil {
		morrer("gravando %s: %v", *out, err)
	}
	fmt.Printf("kev.json: %d entradas (catálogo %s), %.0f KB\n", len(ds.Entradas), cru.CatalogVersion, float64(len(blob))/1024)
}

func coletar(in string) ([]byte, error) {
	if in != "" {
		return os.ReadFile(in)
	}
	fmt.Fprintf(os.Stderr, "baixando %s\n", kevURL)
	cl := &http.Client{Timeout: 60 * time.Second}
	resp, err := cl.Get(kevURL)
	if err != nil {
		return nil, fmt.Errorf("baixando o KEV: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("baixando o KEV: HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 16<<20))
}

func resumir(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 200 {
		s = s[:197] + "..."
	}
	return s
}

func morrer(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "gerar: "+f+"\n", a...)
	os.Exit(1)
}
