package server

import (
	"path/filepath"
	"testing"

	"cangaceiro/llm"
	"cangaceiro/store"
)

// O modelo das flags/.env nunca vence o cadastrado: com perfil, vale o perfil
// (o ativo; sem ativo, o primeiro), e trocar o ativo vale na hora.
func TestLLMSempreOCadastradoNuncaOEnv(t *testing.T) {
	ps, err := store.OpenProfiles(filepath.Join(t.TempDir(), "profiles.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	env := llm.New("http://172.31.87.1:8765/v1", "tok-env", "sonnet")
	s := &Server{Client: env, Profiles: ps}
	m := &Modifier{Profiles: ps, Fallback: env}

	// sem cadastro nenhum, o .env é o único LLM que existe
	if got := s.chatClient(); got != env {
		t.Fatalf("sem perfil devia usar o client das flags, veio %+v", got)
	}

	a := ps.Add(store.LLMProfile{Name: "deepseek", Model: "openrouter:deepseek/x", BaseURL: "http://127.0.0.1:8765/v1", Effort: "low"})
	b := ps.Add(store.LLMProfile{Name: "outro", Model: "openrouter:outro/y", BaseURL: "http://127.0.0.1:8765/v1"})

	if got := s.chatClient(); got.Model != "openrouter:deepseek/x" || got.BaseURL != "http://127.0.0.1:8765/v1" || got.Effort != "low" {
		t.Fatalf("análise fora de missão devia usar o perfil ativo, veio model=%q base=%q effort=%q", got.Model, got.BaseURL, got.Effort)
	}
	c, label, err := m.clientFor("", "")
	if err != nil || c.Model != "openrouter:deepseek/x" {
		t.Fatalf("modificador sem perfil escolhido devia usar o cadastrado, veio %v %q (%s)", err, c.Model, label)
	}

	ps.SetActive(b.ID)
	if got := s.chatClient(); got.Model != "openrouter:outro/y" {
		t.Fatalf("trocar o ativo na UI devia valer na hora, veio %q", got.Model)
	}
	if c, _, _ := m.clientFor(a.ID, ""); c.Model != "openrouter:deepseek/x" {
		t.Fatalf("perfil escolhido explicitamente devia vencer o ativo, veio %q", c.Model)
	}
}
