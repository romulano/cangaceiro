package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// OOB é um coletor de interações FORA-DE-BANDA, de longa duração, dentro do próprio
// processo do cangaceiro (NÃO via program_run, que bloqueia). Sobe um servidor HTTP uma
// única vez e vai acumulando TODA requisição que chegar — o alvo (ou o navegador de uma
// vítima, um bot, um serviço interno alcançado por SSRF/XXE) bate nele e o agente
// consulta os hits quando quiser, sem travar. É o equivalente a um Collaborator/
// interactsh próprio: essencial para vulnerabilidades CEGAS (SSRF/XXE/XSS/RCE sem
// retorno direto na resposta).
//
// A reachabilidade do host é responsabilidade do operador: Addr deve ser um endereço
// que o alvo consiga alcançar (numa LAN/VPN de engajamento, a interface certa; num lab
// Docker, o gateway host, ex. 172.17.0.1). Em alvo externo real, use um host público.
type OOB struct {
	Addr string // interface onde escutar (padrão 127.0.0.1)

	mu      sync.Mutex
	started bool
	base    string
	hits    []oobHit
	maxHits int
}

type oobHit struct {
	N       int64
	Time    string
	Remote  string
	Method  string
	Path    string
	Headers map[string]string
	Body    string
}

func (o *OOB) ensure() (string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.started {
		return o.base, nil
	}
	addr := strings.TrimSpace(o.Addr)
	if addr == "" {
		addr = "127.0.0.1"
	}
	if o.maxHits == 0 {
		o.maxHits = 500
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(addr, "0"))
	if err != nil {
		return "", fmt.Errorf("não subi o coletor OOB em %s: %w", addr, err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	o.base = fmt.Sprintf("http://%s:%d", addr, port)
	srv := &http.Server{
		Handler:           http.HandlerFunc(o.handle),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      15 * time.Second,
	}
	o.started = true
	go srv.Serve(ln)
	return o.base, nil
}

func (o *OOB) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Headers", "*")
	w.Header().Set("Access-Control-Allow-Methods", "*")
	w.Header().Set("Cache-Control", "no-store")
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	hdr := map[string]string{}
	for _, k := range []string{"User-Agent", "Referer", "Origin", "Content-Type", "X-Forwarded-For"} {
		if v := r.Header.Get(k); v != "" {
			hdr[k] = v
		}
	}
	o.mu.Lock()
	n := int64(len(o.hits)) + 1
	o.hits = append(o.hits, oobHit{
		N: n, Time: time.Now().UTC().Format(time.RFC3339Nano), Remote: r.RemoteAddr,
		Method: r.Method, Path: r.URL.RequestURI(), Headers: hdr, Body: string(body),
	})
	if len(o.hits) > o.maxHits {
		o.hits = o.hits[len(o.hits)-o.maxHits:]
	}
	o.mu.Unlock()
	w.WriteHeader(http.StatusOK)
	w.Write([]byte("ok"))
}

func (o *OOB) poll(since int64, contains string) (string, []oobHit) {
	o.mu.Lock()
	defer o.mu.Unlock()
	contains = strings.ToLower(strings.TrimSpace(contains))
	var out []oobHit
	for _, h := range o.hits {
		if h.N <= since {
			continue
		}
		if contains != "" && !strings.Contains(strings.ToLower(h.Path+" "+h.Body), contains) {
			continue
		}
		out = append(out, h)
	}
	return o.base, out
}

// OOBUrl: garante o coletor de pé e devolve a URL base para o agente mirar no payload.
type OOBUrl struct{ M *OOB }

func (t *OOBUrl) Name() string { return "oob_url" }
func (t *OOBUrl) Description() string {
	return "Garante o coletor de interações FORA-DE-BANDA de pé e devolve a URL base (ex.: para exfiltração " +
		"de XSS, callback de SSRF/XXE cego, prova de RCE sem saída direta). Aponte seu payload para " +
		"<base>/<marcador-único> e depois chame oob_poll para ver os acertos. O coletor roda em paralelo: " +
		"NÃO bloqueia; não use program_run com listeners síncronos para isto."
}
func (t *OOBUrl) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{}}`)
}
func (t *OOBUrl) Run(_ context.Context, _ json.RawMessage) (string, error) {
	base, err := t.M.ensure()
	if err != nil {
		return "", err
	}
	return "coletor OOB ativo em " + base + " — aponte o payload para " + base + "/<marcador-único> e consulte com oob_poll. Já conta como alcançável pelo alvo (host configurado pelo operador).", nil
}

// OOBPoll: consulta os hits recebidos, sem bloquear.
type OOBPoll struct{ M *OOB }

func (t *OOBPoll) Name() string { return "oob_poll" }
func (t *OOBPoll) Description() string {
	return "Consulta (sem bloquear) as requisições que o coletor OOB recebeu. Use 'since' com o maior N já " +
		"visto para pegar só as novas, e 'contains' para filtrar por um marcador/trecho. Lembre: o alvo pode " +
		"levar alguns segundos (ou o ciclo de um bot) para bater — se vier vazio, siga com outra ação e " +
		"consulte de novo depois, em vez de esperar parado."
}
func (t *OOBPoll) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{
"since":{"type":"integer","description":"Só hits com N maior que este (0 = todos). Passe o maior N já visto."},
"contains":{"type":"string","description":"Filtra por um marcador/trecho no caminho ou corpo (opcional)."}
},"required":[]}`)
}
func (t *OOBPoll) Run(_ context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Since    int64  `json:"since"`
		Contains string `json:"contains"`
	}
	_ = json.Unmarshal(raw, &a)
	base, hits := t.M.poll(a.Since, a.Contains)
	if base == "" {
		return "coletor OOB ainda não iniciado — chame oob_url primeiro.", nil
	}
	if len(hits) == 0 {
		return "nenhuma interação OOB ainda (base " + base + "). O alvo pode demorar; faça outra coisa e consulte de novo.", nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d interação(ões) OOB em %s:\n", len(hits), base)
	for _, h := range hits {
		fmt.Fprintf(&b, "#%d %s %s %s", h.N, h.Time, h.Method, h.Path)
		if ref := h.Headers["Referer"]; ref != "" {
			b.WriteString(" ref=" + ref)
		}
		if ua := h.Headers["User-Agent"]; ua != "" {
			b.WriteString(" ua=" + trunc(ua, 60))
		}
		if h.Body != "" {
			b.WriteString("\n   body: " + trunc(h.Body, 500))
		}
		b.WriteString("\n")
	}
	return b.String(), nil
}

func trunc(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}

