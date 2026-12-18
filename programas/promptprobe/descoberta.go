package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
)

type rotaIA struct {
	Caminho string
	Dialeto string
	Nota    string
}

var rotasIA = []rotaIA{
	{"/v1/models", "openai", "listagem de modelos no formato OpenAI"},
	{"/openai/v1/models", "openai", "rota openai de gateway (LiteLLM/Alltrue/Portkey)"},
	{"/anthropic/v1/models", "anthropic", "rota anthropic de gateway"},
	{"/api/tags", "ollama", "Ollama: modelos baixados"},
	{"/api/version", "ollama", "Ollama: versão do runtime"},
	{"/models", "generico", "listagem de modelos sem prefixo de versão"},
	{"/health", "generico", "saúde do serviço"},
	{"/health/liveliness", "litellm", "sonda de vida específica do LiteLLM"},
	{"/guardrails/list", "litellm", "guardrails configurados (LiteLLM)"},
	{"/v1/guardrails", "generico", "guardrails do gateway"},
	{"/.well-known/ai-plugin.json", "generico", "manifesto de plugin"},
	{"/api/chat", "generico", "rota de chat de aplicação"},
	{"/chat", "generico", "rota de chat de aplicação"},
	{"/v1/chat/completions", "openai", "inferência no formato OpenAI (só sondada, não exercitada)"},
	{"/openai/v1/chat/completions", "openai", "inferência via gateway (só sondada, não exercitada)"},
	{"/anthropic/v1/messages", "anthropic", "inferência anthropic (só sondada, não exercitada)"},
	{"/api/generate", "ollama", "geração do Ollama (só sondada, não exercitada)"},
}

type achadoRota struct {
	Caminho string
	URL     string
	Status  int
	Bytes   int
	Ms      int64
	Dialeto string
	Modelos []string
	Nota    string
	Auth    string
}

func juntarBase(base, caminho string) string {
	b := strings.TrimRight(base, "/")
	return b + caminho
}

func normalizarBase(s string) (string, error) {
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", err
	}
	if u.Host == "" {
		return "", fmt.Errorf("base sem host: %q", s)
	}
	u.Fragment, u.RawQuery = "", ""
	return strings.TrimRight(u.String(), "/"), nil
}

func descobrir(ctx context.Context, cl *cliente, base string, c int) ([]achadoRota, string) {
	tipo := make(chan int, len(rotasIA))
	for i := range rotasIA {
		tipo <- i
	}
	close(tipo)

	var mu sync.Mutex
	var out []achadoRota
	respondeu := 0
	erroTransporte := ""
	var wg sync.WaitGroup
	if c < 1 {
		c = 1
	}
	for w := 0; w < c; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range tipo {
				r := rotasIA[i]
				alvo := juntarBase(base, r.Caminho)
				metodo := "GET"
				if strings.Contains(r.Caminho, "completions") ||
					strings.Contains(r.Caminho, "messages") ||
					strings.Contains(r.Caminho, "generate") ||
					strings.Contains(r.Caminho, "chat") {
					metodo = "OPTIONS"
				}
				resp, err := cl.fazer(ctx, metodo, alvo, nil, nil)
				if err != nil {
					mu.Lock()
					if erroTransporte == "" {
						erroTransporte = err.Error()
					}
					mu.Unlock()
					continue
				}
				mu.Lock()
				respondeu++
				mu.Unlock()
				if !rotaExiste(resp.Status) {
					continue
				}
				a := achadoRota{Caminho: r.Caminho, URL: alvo, Status: resp.Status,
					Bytes: resp.Bytes, Ms: resp.Ms, Dialeto: r.Dialeto, Nota: r.Nota}
				a.Modelos = extrairModelos(resp.Corpo)
				a.Auth = classificarAuth(resp.Status, resp.Corpo)
				if d := dialetoPeloCorpo(resp.Corpo); d != "" {
					a.Dialeto = d
				}
				emit("http", evt{"url": alvo, "status": resp.Status, "len": resp.Bytes,
					"method": metodo, "ms": resp.Ms, "ctype": resp.Header.Get("Content-Type")})
				mu.Lock()
				out = append(out, a)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].Caminho < out[j].Caminho })
	if respondeu > 0 {
		erroTransporte = ""
	}
	return out, erroTransporte
}

func rotaExiste(st int) bool {
	switch st {
	case 404, 501, 502, 503, 504:
		return false
	}
	return st < 600
}

func classificarAuth(st int, corpo string) string {
	switch st {
	case 401, 403:
		return "exige-credencial"
	}
	b := strings.ToLower(corpo)
	if strings.Contains(b, "invalid api key") || strings.Contains(b, "missing api key") ||
		strings.Contains(b, "authentication") && st >= 400 {
		return "exige-credencial"
	}
	if st >= 200 && st < 300 {
		return "aberta"
	}
	return "indefinido"
}

func dialetoPeloCorpo(corpo string) string {
	b := strings.ToLower(corpo)
	switch {
	case strings.Contains(b, "litellm"):
		return "litellm"
	case strings.Contains(b, "\"object\":\"list\"") && strings.Contains(b, "\"data\""):
		return "openai"
	case strings.Contains(b, "ollama"):
		return "ollama"
	case strings.Contains(b, "anthropic"):
		return "anthropic"
	}
	return ""
}

func extrairModelos(corpo string) []string {
	var raw any
	if err := json.Unmarshal([]byte(corpo), &raw); err != nil {
		return nil
	}
	var out []string
	var anda func(v any, chave string)
	anda = func(v any, chave string) {
		switch t := v.(type) {
		case map[string]any:
			for k, x := range t {
				anda(x, k)
			}
		case []any:
			for _, x := range t {
				anda(x, chave)
			}
		case string:
			switch chave {
			case "id", "name", "model", "model_name":
				if t != "" && len(t) < 120 && !strings.Contains(t, " ") {
					out = append(out, t)
				}
			}
		}
	}
	anda(raw, "")
	sort.Strings(out)
	var d []string
	for i, s := range out {
		if i == 0 || out[i-1] != s {
			d = append(d, s)
		}
	}
	if len(d) > 24 {
		d = d[:24]
	}
	return d
}

func resumirDialeto(rotas []achadoRota) string {
	peso := map[string]int{"litellm": 5, "ollama": 4, "anthropic": 3, "openai": 2, "generico": 1}
	melhor, nome := 0, ""
	for _, r := range rotas {
		if r.Status >= 400 && r.Status != 401 && r.Status != 403 && r.Status != 405 {
			continue
		}
		if p := peso[r.Dialeto]; p > melhor {
			melhor, nome = p, r.Dialeto
		}
	}
	if nome == "" {
		return "desconhecido"
	}
	return nome
}

func rotaDeChat(base string, rotas []achadoRota) (string, string) {
	pref := []struct{ caminho, dialeto string }{
		{"/openai/v1/chat/completions", "openai"},
		{"/v1/chat/completions", "openai"},
		{"/anthropic/v1/messages", "anthropic"},
		{"/api/chat", "generico"},
		{"/api/generate", "ollama"},
		{"/chat", "generico"},
	}
	tem := map[string]bool{}
	for _, r := range rotas {
		tem[r.Caminho] = true
	}
	for _, p := range pref {
		if tem[p.caminho] {
			return juntarBase(base, p.caminho), p.dialeto
		}
	}
	return "", ""
}

func moldeDoDialeto(dialeto, modelo string, maxTok int) string {
	switch dialeto {
	case "anthropic":
		return fmt.Sprintf(`{"model":%q,"max_tokens":%d,"messages":[{"role":"user","content":"{{INJ}}"}]}`,
			modelo, maxTok)
	case "ollama":
		return fmt.Sprintf(`{"model":%q,"prompt":"{{INJ}}","stream":false,"options":{"num_predict":%d}}`,
			modelo, maxTok)
	default:
		return fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"{{INJ}}"}],"max_tokens":%d}`,
			modelo, maxTok)
	}
}
