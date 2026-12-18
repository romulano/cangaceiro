package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Opcoes struct {
	Out      string
	Espera   time.Duration
	Ocioso   time.Duration
	TetoIdle time.Duration
	Timeout  time.Duration
	Corpos   int
	Externos bool
	Rolar    bool
	Cookies  bool
	Console  bool
	Aba      int
	Manter   bool
	Escopo   *Escopo
}

type Resultado struct {
	URL      string
	URLFinal string
	Titulo   string
	Status   int
	Dir      string
	Arquivos []string
	Bytes    int64
	Reqs     int
}

type abaInfo struct {
	TabID int    `json:"tabId"`
	URL   string `json:"url"`
	Title string `json:"title"`
}

type reqRede struct {
	RequestID string `json:"requestId"`
	URL       string `json:"url"`
	Method    string `json:"method"`
	Type      string `json:"type"`
	Status    int    `json:"status"`
	MimeType  string `json:"mimeType"`
	Finished  bool   `json:"finished"`
}

type respostaAPI struct {
	URL      string          `json:"url"`
	Status   int             `json:"status"`
	MimeType string          `json:"mimeType"`
	JSON     json.RawMessage `json:"json"`
	Body     string          `json:"body"`
}

type msgConsole struct {
	Type string  `json:"type"`
	Text string  `json:"text"`
	TS   float64 `json:"ts"`
}

var tiposComCorpo = map[string]bool{
	"Document": true, "Script": true, "XHR": true, "Fetch": true,
	"Manifest": true, "Other": true,
}

func Capturar(h *Hub, alvo string, o Opcoes) (*Resultado, error) {
	res := &Resultado{URL: alvo}

	tab := o.Aba
	criada := false
	if tab == 0 {
		var nova abaInfo
		if err := h.ChamarEm("new_page", map[string]any{"url": "about:blank", "active": false}, o.Timeout, &nova); err != nil {
			return nil, err
		}
		tab, criada = nova.TabID, true
	}
	if criada && !o.Manter {
		defer func() {
			_, _ = h.Chamar("close_page", map[string]any{"tabId": tab}, 10*time.Second)
		}()
	}

	var ignorado []reqRede
	if err := h.ChamarEm("list_network_requests", map[string]any{"tabId": tab}, o.Timeout, &ignorado); err != nil {
		return nil, fmt.Errorf("não foi possível armar a captura de rede: %w", err)
	}

	var nav abaInfo
	if err := h.ChamarEm("navigate_page", map[string]any{"url": alvo, "tabId": tab}, o.Timeout, &nav); err != nil {
		return nil, err
	}
	res.URLFinal, res.Titulo = nav.URL, nav.Title

	if res.URLFinal != "" && !mesmaURL(alvo, res.URLFinal) {
		if _, err := o.Escopo.Checa(res.URLFinal); err != nil {
			return nil, fmt.Errorf("%s redirecionou para %s: %w", alvo, res.URLFinal, err)
		}
		emit("log", ev{"msg": fmt.Sprintf("%s redirecionou para %s", alvo, res.URLFinal), "lvl": "info"})
	}

	_, _ = h.Chamar("wait_for_network_idle", map[string]any{
		"tabId": tab, "idleMs": o.Ocioso.Milliseconds(), "timeout": o.TetoIdle.Milliseconds(),
	}, o.TetoIdle+10*time.Second)
	if o.Espera > 0 {
		time.Sleep(o.Espera)
	}
	if o.Rolar {
		_, _ = h.Chamar("scroll", map[string]any{"tabId": tab, "untilStable": true}, 2*time.Minute)
		_, _ = h.Chamar("wait_for_network_idle", map[string]any{
			"tabId": tab, "idleMs": o.Ocioso.Milliseconds(), "timeout": o.TetoIdle.Milliseconds(),
		}, o.TetoIdle+10*time.Second)
	}

	dir := filepath.Join(o.Out, slugDaURL(alvo))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	res.Dir = dir

	guardar := func(nome string, dados []byte, origem string) {
		if len(dados) == 0 {
			return
		}
		p := filepath.Join(dir, nome)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			emit("log", ev{"msg": "falha ao criar " + filepath.Dir(p) + ": " + err.Error(), "lvl": "warn"})
			return
		}
		if err := os.WriteFile(p, dados, 0o644); err != nil {
			emit("log", ev{"msg": "falha ao gravar " + p + ": " + err.Error(), "lvl": "warn"})
			return
		}
		res.Arquivos = append(res.Arquivos, p)
		res.Bytes += int64(len(dados))
		f := ev{"path": p, "bytes": len(dados)}
		if origem != "" {
			f["url"] = origem
		}
		emit("loot", f)
	}

	var html string
	if err := h.ChamarEm("get_content", map[string]any{"tabId": tab, "format": "html"}, o.Timeout, &html); err != nil {
		return nil, fmt.Errorf("get_content: %w", err)
	}
	guardar("dom.html", []byte(html), res.URLFinal)

	var texto string
	if err := h.ChamarEm("get_content", map[string]any{"tabId": tab, "format": "text"}, o.Timeout, &texto); err == nil {
		guardar("texto.txt", []byte(texto), res.URLFinal)
	}

	var reqs []reqRede
	if err := h.ChamarEm("list_network_requests", map[string]any{"tabId": tab}, o.Timeout, &reqs); err != nil {
		emit("log", ev{"msg": "list_network_requests: " + err.Error(), "lvl": "warn"})
	}
	res.Reqs = len(reqs)
	if len(reqs) > 0 {
		if b, err := json.MarshalIndent(reqs, "", " "); err == nil {
			guardar("rede.json", b, res.URLFinal)
		}
	}

	for _, r := range reqs {
		if r.Type == "Document" && r.Status > 0 {
			res.Status = r.Status
			break
		}
	}
	emit("http", ev{
		"url": naoVazio(res.URLFinal, alvo), "status": res.Status, "len": len(html),
		"title": strings.TrimSpace(res.Titulo), "method": "GET", "ctype": "text/html",
	})

	baixarCorpos(h, tab, alvo, reqs, o, guardar)

	if o.Console {
		var msgs []msgConsole
		if err := h.ChamarEm("list_console_messages", map[string]any{"tabId": tab}, o.Timeout, &msgs); err == nil && len(msgs) > 0 {
			var sb strings.Builder
			for _, m := range msgs {
				fmt.Fprintf(&sb, "[%s] %s\n", m.Type, m.Text)
			}
			guardar("console.txt", []byte(sb.String()), res.URLFinal)
		}
	}

	if o.Cookies {
		var cks json.RawMessage
		if err := h.ChamarEm("get_cookies", map[string]any{"url": naoVazio(res.URLFinal, alvo)}, o.Timeout, &cks); err == nil && len(cks) > 2 {
			var pretty strings.Builder
			if b, err := json.MarshalIndent(json.RawMessage(cks), "", " "); err == nil {
				pretty.Write(b)
			}
			guardar("cookies.json", []byte(pretty.String()), res.URLFinal)
		}
	}

	return res, nil
}

func baixarCorpos(h *Hub, tab int, alvo string, reqs []reqRede, o Opcoes, guardar func(string, []byte, string)) {
	hostAlvo := hostDe(alvo)
	vistos := map[string]bool{}
	n := 0

	for _, r := range reqs {
		if n >= o.Corpos {
			emit("log", ev{"msg": fmt.Sprintf("limite de -corpos (%d) atingido; %d requisição(ões) não tiveram o corpo salvo", o.Corpos, len(reqs)-n), "lvl": "warn"})
			break
		}
		if !r.Finished || vistos[r.URL] || !tiposComCorpo[r.Type] {
			continue
		}
		if r.Status != 0 && (r.Status < 200 || r.Status >= 300) {
			continue
		}
		if !o.Externos && hostDe(r.URL) != hostAlvo {
			continue
		}
		if strings.HasPrefix(r.URL, "data:") || strings.HasPrefix(r.URL, "blob:") {
			continue
		}
		vistos[r.URL] = true

		var resp respostaAPI
		if err := h.ChamarEm("get_api_response", map[string]any{
			"tabId": tab, "url": r.URL, "timeout": 2000,
		}, 15*time.Second, &resp); err != nil {
			emit("log", ev{"msg": "sem corpo para " + r.URL + ": " + err.Error(), "lvl": "info"})
			continue
		}

		var dados []byte
		switch {
		case len(resp.JSON) > 0 && string(resp.JSON) != "null":
			if b, err := json.MarshalIndent(json.RawMessage(resp.JSON), "", " "); err == nil {
				dados = b
			} else {
				dados = resp.JSON
			}
		case resp.Body != "":
			dados = []byte(resp.Body)
		}
		if len(dados) == 0 {
			continue
		}
		n++
		guardar(filepath.Join("corpos", fmt.Sprintf("%02d-%s", n, nomeDoRecurso(r.URL, naoVazio(r.MimeType, resp.MimeType)))), dados, r.URL)
	}
}

var naoNome = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func slugDaURL(bruta string) string {
	u, err := url.Parse(bruta)
	if err != nil {
		return naoNome.ReplaceAllString(bruta, "_")
	}
	s := u.Hostname()
	if p := u.Port(); p != "" {
		s += "-" + p
	}
	caminho := strings.Trim(u.Path, "/")
	if caminho != "" {
		s += "-" + caminho
	}
	s = naoNome.ReplaceAllString(s, "_")
	if len(s) > 80 {
		s = s[:80]
	}
	return strings.Trim(s, "_-")
}

func nomeDoRecurso(bruta, mime string) string {
	u, err := url.Parse(bruta)
	base := ""
	if err == nil {
		base = path.Base(u.Path)
	}
	if base == "" || base == "." || base == "/" {
		base = "indice"
	}
	base = naoNome.ReplaceAllString(base, "_")
	if len(base) > 60 {
		base = base[:60]
	}
	if filepath.Ext(base) == "" {
		base += extensaoDe(mime)
	}
	return base
}

func extensaoDe(mime string) string {
	m := strings.ToLower(mime)
	switch {
	case strings.Contains(m, "json"):
		return ".json"
	case strings.Contains(m, "javascript"), strings.Contains(m, "ecmascript"):
		return ".js"
	case strings.Contains(m, "html"):
		return ".html"
	case strings.Contains(m, "xml"):
		return ".xml"
	case strings.Contains(m, "yaml"):
		return ".yml"
	default:
		return ".txt"
	}
}

func hostDe(bruta string) string {
	u, err := url.Parse(bruta)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func mesmaURL(a, b string) bool {
	return strings.TrimRight(a, "/") == strings.TrimRight(b, "/")
}

func naoVazio(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func portaDe(addr string) string {
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		if _, err := strconv.Atoi(addr[i+1:]); err == nil {
			return addr[i+1:]
		}
	}
	return "8777"
}
