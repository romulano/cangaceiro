package store

import (
	"strings"
	"time"
)

// Capability é uma PRIMITIVA/capacidade de ataque CONFIRMADA e reutilizável numa
// missão — algo que o agente JÁ provou que consegue fazer (ex.: "executo JS como o
// bot admin", "tenho leitura SQL na tabela X", "SSRF alcança o host interno Y",
// "forjo token válido"). Serve para o planejador construir a cadeia EM CIMA do que já
// foi provado, em vez de re-testar. Diferente de Finding (que é o achado reportável) e
// de Fact (observação solta): a capacidade é um bloco de construção da exploração.
type Capability struct {
	ID      int64  `json:"id"`
	Time    string `json:"time"`
	TaskID  string `json:"task,omitempty"`
	Kind    string `json:"kind"`              // rce | sqli | xss | ssrf | lfi | upload | authz-bypass | token-forge | deserialization | leak | foothold | other
	Target  string `json:"target,omitempty"`  // onde a primitiva vale (host/endpoint/parâmetro)
	Summary string `json:"summary"`           // o que a capacidade permite, em 1 frase
	PoC     string `json:"poc,omitempty"`     // a prova/payload que FUNCIONA (reutilizável)
	Precond string `json:"precond,omitempty"` // pré-condições para reusar (sessão, token, janela)
}

// SaveCapability grava uma capacidade confirmada, deduplicando por tarefa+kind+target+resumo.
func (s *Store) SaveCapability(c Capability) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	task := c.TaskID
	if task == "" {
		task = s.cur
	}
	for _, ex := range s.capabilities {
		if ex.TaskID == task && strings.EqualFold(ex.Kind, c.Kind) &&
			sameTargetLoose(ex.Target, c.Target) && textNearDup(ex.Summary, c.Summary, 0.8) {
			return ex.ID
		}
	}
	c.ID = s.nextCapID
	s.nextCapID++
	c.TaskID = task
	if c.Time == "" {
		c.Time = time.Now().Format(time.RFC3339)
	}
	if c.Kind == "" {
		c.Kind = "other"
	}
	s.capabilities = append(s.capabilities, c)
	appendJSON(s.capabilitiesF, c)
	return c.ID
}

func (s *Store) Capabilities() []Capability { return s.CapabilitiesFor("") }

func (s *Store) CapabilitiesFor(task string) []Capability {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Capability, 0, len(s.capabilities))
	for _, c := range s.capabilities {
		if task != "" && c.TaskID != task {
			continue
		}
		out = append(out, c)
	}
	return out
}

// ClassifyCapabilityKind deriva o kind de uma capacidade a partir de um título/texto de
// achado, para auto-registrar capacidades sem depender do modelo. Devolve "" quando o
// texto não parece uma primitiva de ATAQUE encadeável (ex.: recon, config, cabeçalho).
func ClassifyCapabilityKind(text string) string {
	t := strings.ToLower(text)
	switch {
	case containsAny(t, "rce", "remote code", "execução de comando", "execucao de comando", "command injection", "command exec", "webshell", "shell remoto"):
		return "rce"
	case containsAny(t, "sql injection", "sqli", "injeção sql", "injecao sql"):
		return "sqli"
	case containsAny(t, "xss", "cross-site scripting", "script no navegador", "executa js"):
		return "xss"
	case containsAny(t, "ssrf", "server-side request", "requisição interna", "requisicao interna"):
		return "ssrf"
	case containsAny(t, "lfi", "path traversal", "directory traversal", "leitura de arquivo", "arbitrary file read", "file read"):
		return "lfi"
	case containsAny(t, "upload", "arbitrary file write", "escrita de arquivo"):
		return "upload"
	case containsAny(t, "idor", "bola", "bfla", "bypass de autor", "broken access", "mass assignment", "privilege escalation", "escalonamento de privil", "authz", "autorização quebrada", "autorizacao quebrada"):
		return "authz-bypass"
	case containsAny(t, "jwt", "forja de token", "token forge", "segredo hmac", "assinatura", "sign", "chave secreta", "secret key", "secret_key"):
		return "token-forge"
	case containsAny(t, "deserial", "desserial"):
		return "deserialization"
	case containsAny(t, "ssti", "template injection"):
		return "rce"
	case containsAny(t, "vaz", "leak", "exposed", "exposição", "exposicao", "dump", "extração de dados", "extracao de dados"):
		return "leak"
	case containsAny(t, "auth bypass", "bypass de autenticação", "bypass de autenticacao", "login bypass"):
		return "authz-bypass"
	}
	return ""
}

func containsAny(hay string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(hay, n) {
			return true
		}
	}
	return false
}
