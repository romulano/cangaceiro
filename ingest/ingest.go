// Package ingest transforma a SAÍDA ESTRUTURADA de scanners direto no grafo de
// ativos/fatos, em vez de deixar o LLM reparsear texto de nmap/nuclei (caro,
// frágil, alucinável). Reconhece:
//
//   - nmap XML (-oX): hosts, portas abertas, serviços e versões;
//   - nuclei JSONL (-jsonl): cada match vira um fato (e o alvo, um ativo);
//   - NDJSON genérico: a convenção -json do arsenal do Cangaceiro, por heurística
//     de chaves comuns (host/port/service/url/title/tech/severity).
//
// Devolve ativos e fatos NORMALIZADOS; a dedup é do store (AddAsset/SaveFact).
package ingest

import (
	"bufio"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"strings"

	"cangaceiro/store"
)

// Result é o que foi extraído de uma saída de scanner.
type Result struct {
	Assets []store.Asset
	Facts  []store.Fact
	Format string // formato detectado: nmap-xml | nuclei-jsonl | ndjson
}

// Auto detecta o formato pelo conteúdo e faz o parse. `src` é um rótulo de
// origem (nome do arquivo/ferramenta) usado nos fatos.
func Auto(data []byte, src string) (Result, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return Result{}, fmt.Errorf("conteúdo vazio")
	}
	if strings.HasPrefix(trimmed, "<?xml") || strings.Contains(trimmed, "<nmaprun") {
		return parseNmap(data, src)
	}
	// JSONL/NDJSON: primeira linha não-vazia é um objeto JSON
	if looksJSONL(trimmed) {
		if isNuclei(trimmed) {
			return parseNucleiJSONL(data, src)
		}
		return parseNDJSON(data, src)
	}
	return Result{}, fmt.Errorf("formato não reconhecido (esperava nmap XML, nuclei JSONL ou NDJSON)")
}

func looksJSONL(s string) bool {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		return strings.HasPrefix(line, "{")
	}
	return false
}

func isNuclei(s string) bool {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		return strings.Contains(line, `"template-id"`) || strings.Contains(line, `"template_id"`) || strings.Contains(line, `"matched-at"`)
	}
	return false
}

// ---- nmap XML ----

type nmapRun struct {
	Hosts []struct {
		Status struct {
			State string `xml:"state,attr"`
		} `xml:"status"`
		Addresses []struct {
			Addr string `xml:"addr,attr"`
			Type string `xml:"addrtype,attr"`
		} `xml:"address"`
		Hostnames struct {
			Hostname []struct {
				Name string `xml:"name,attr"`
			} `xml:"hostname"`
		} `xml:"hostnames"`
		Ports struct {
			Port []struct {
				Protocol string `xml:"protocol,attr"`
				PortID   string `xml:"portid,attr"`
				State    struct {
					State string `xml:"state,attr"`
				} `xml:"state"`
				Service struct {
					Name    string `xml:"name,attr"`
					Product string `xml:"product,attr"`
					Version string `xml:"version,attr"`
				} `xml:"service"`
			} `xml:"port"`
		} `xml:"ports"`
	} `xml:"host"`
}

func parseNmap(data []byte, src string) (Result, error) {
	var run nmapRun
	if err := xml.Unmarshal(data, &run); err != nil {
		return Result{}, fmt.Errorf("nmap XML inválido: %w", err)
	}
	res := Result{Format: "nmap-xml"}
	for _, h := range run.Hosts {
		if h.Status.State != "" && h.Status.State != "up" {
			continue
		}
		ip := ""
		for _, a := range h.Addresses {
			if a.Type == "ipv4" || a.Type == "ipv6" {
				ip = a.Addr
				break
			}
		}
		if ip == "" && len(h.Addresses) > 0 {
			ip = h.Addresses[0].Addr
		}
		if ip == "" {
			continue
		}
		hostMeta := map[string]string{}
		for _, hn := range h.Hostnames.Hostname {
			if hn.Name != "" {
				hostMeta["hostname"] = hn.Name
				break
			}
		}
		res.Assets = append(res.Assets, store.Asset{Type: "host", Value: ip, Meta: nilIfEmpty(hostMeta)})
		for _, p := range h.Ports.Port {
			if p.State.State != "open" {
				continue
			}
			svcVal := fmt.Sprintf("%s:%s/%s", ip, p.PortID, p.Protocol)
			meta := map[string]string{}
			if p.Service.Name != "" {
				meta["service"] = p.Service.Name
			}
			if p.Service.Product != "" {
				meta["product"] = p.Service.Product
			}
			if p.Service.Version != "" {
				meta["version"] = p.Service.Version
			}
			res.Assets = append(res.Assets, store.Asset{Type: "service", Value: svcVal, Parent: ip, Meta: nilIfEmpty(meta)})
			if p.Service.Product != "" {
				tech := strings.TrimSpace(p.Service.Product + " " + p.Service.Version)
				res.Assets = append(res.Assets, store.Asset{Type: "tech", Value: tech, Parent: svcVal})
			}
			summary := fmt.Sprintf("porta %s/%s aberta em %s", p.PortID, p.Protocol, ip)
			if s := strings.TrimSpace(p.Service.Name + " " + p.Service.Product + " " + p.Service.Version); s != "" {
				summary += " (" + s + ")"
			}
			res.Facts = append(res.Facts, store.Fact{Target: ip, Summary: summary, Detail: "via " + src + " (nmap)", Confidence: "observed"})
		}
	}
	if len(res.Assets) == 0 {
		return res, fmt.Errorf("nmap XML sem hosts up/portas abertas")
	}
	return res, nil
}

// ---- nuclei JSONL ----

type nucleiLine struct {
	TemplateID  string `json:"template-id"`
	TemplateID2 string `json:"template_id"`
	Type        string `json:"type"`
	Host        string `json:"host"`
	MatchedAt   string `json:"matched-at"`
	MatchedAt2  string `json:"matched_at"`
	Info        struct {
		Name     string   `json:"name"`
		Severity string   `json:"severity"`
		Tags     []string `json:"tags"`
	} `json:"info"`
}

func (n nucleiLine) template() string {
	if n.TemplateID != "" {
		return n.TemplateID
	}
	return n.TemplateID2
}
func (n nucleiLine) matched() string {
	if n.MatchedAt != "" {
		return n.MatchedAt
	}
	return n.MatchedAt2
}

func parseNucleiJSONL(data []byte, src string) (Result, error) {
	res := Result{Format: "nuclei-jsonl"}
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 0, 1<<20), 8<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var n nucleiLine
		if json.Unmarshal([]byte(line), &n) != nil {
			continue
		}
		target := n.matched()
		if target == "" {
			target = n.Host
		}
		if target == "" {
			continue
		}
		if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
			res.Assets = append(res.Assets, store.Asset{Type: "endpoint", Value: target})
		}
		sev := strings.ToLower(n.Info.Severity)
		name := n.Info.Name
		if name == "" {
			name = n.template()
		}
		summary := fmt.Sprintf("nuclei [%s] %s em %s", sev, name, target)
		detail := "template " + n.template()
		if len(n.Info.Tags) > 0 {
			detail += " · tags: " + strings.Join(n.Info.Tags, ",")
		}
		detail += " · via " + src
		conf := "observed"
		if sev == "info" {
			conf = "inferred"
		}
		res.Facts = append(res.Facts, store.Fact{Target: target, Summary: summary, Detail: detail, Confidence: conf})
	}
	if err := sc.Err(); err != nil {
		return res, err
	}
	if len(res.Facts) == 0 {
		return res, fmt.Errorf("nuclei JSONL sem matches legíveis")
	}
	return res, nil
}

// ---- NDJSON genérico (convenção -json do arsenal) ----

func parseNDJSON(data []byte, src string) (Result, error) {
	res := Result{Format: "ndjson"}
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 0, 1<<20), 8<<20)
	n := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) != nil {
			continue
		}
		n++
		host := firstStr(m, "host", "ip", "address", "target")
		port := firstStr(m, "port")
		url := firstStr(m, "url", "endpoint", "uri")
		service := firstStr(m, "service", "scheme", "protocol")
		tech := firstStr(m, "tech", "product", "server", "technology")
		title := firstStr(m, "title", "name", "finding", "message", "msg")
		sev := firstStr(m, "severity", "sev", "risk")

		switch {
		case url != "":
			res.Assets = append(res.Assets, store.Asset{Type: "endpoint", Value: url})
		case host != "" && port != "":
			res.Assets = append(res.Assets, store.Asset{Type: "service", Value: host + ":" + port, Parent: host})
			res.Assets = append(res.Assets, store.Asset{Type: "host", Value: host})
		case host != "":
			res.Assets = append(res.Assets, store.Asset{Type: "host", Value: host})
		}
		if tech != "" {
			parent := url
			if parent == "" && host != "" {
				parent = host
			}
			res.Assets = append(res.Assets, store.Asset{Type: "tech", Value: tech, Parent: parent})
		}
		target := firstNonEmpty(url, host, service)
		if title != "" && target != "" {
			summary := title
			if sev != "" {
				summary = "[" + sev + "] " + summary
			}
			res.Facts = append(res.Facts, store.Fact{Target: target, Summary: summary, Detail: "via " + src + " (ndjson)", Confidence: "observed"})
		}
	}
	if err := sc.Err(); err != nil {
		return res, err
	}
	if n == 0 {
		return res, fmt.Errorf("NDJSON sem objetos legíveis")
	}
	if len(res.Assets) == 0 && len(res.Facts) == 0 {
		return res, fmt.Errorf("NDJSON sem campos reconhecíveis (host/port/url/service/title)")
	}
	return res, nil
}

func firstStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch t := v.(type) {
			case string:
				if strings.TrimSpace(t) != "" {
					return strings.TrimSpace(t)
				}
			case float64:
				return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%f", t), "0"), ".")
			case bool:
				if t {
					return "true"
				}
			}
		}
	}
	return ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func nilIfEmpty(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	return m
}
