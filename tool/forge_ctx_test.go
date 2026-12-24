package tool

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"cangaceiro/llm"
)

// chatterEspiaCtx registra se foi chamado e o estado do contexto que recebeu.
// Recusa de propósito (devolve erro) para o teste não depender de toolchain Go
// nem de compilação real — basta provar que a forja CHEGOU a chamar a LLM, e
// com um contexto vivo.
type chatterEspiaCtx struct {
	chamado bool
	ctxErr  error
}

func (c *chatterEspiaCtx) Chat(ctx context.Context, _ []llm.Message, _ []llm.Tool) (llm.Message, string, error) {
	c.chamado = true
	c.ctxErr = ctx.Err()
	return llm.Message{}, "", errors.New("recusa de propósito")
}

// TestForjaFinalizaMesmoComMissaoCancelada trava a regra: uma forja já iniciada
// NÃO é abortada pelo cancelamento/teto da missão. Passamos um ctx de missão JÁ
// cancelado; a forja deve mesmo assim chamar a LLM, e com um contexto VIVO
// (próprio, desacoplado), em vez de retornar context.Canceled de imediato.
//
// Antes do fix, Run fazia `if ctx.Err() != nil { return ctx.Err() }` e
// abortava sem nunca chamar a LLM — este teste pega essa regressão.
func TestForjaFinalizaMesmoComMissaoCancelada(t *testing.T) {
	esp := &chatterEspiaCtx{}
	bin := t.TempDir()
	comandoFalso(t, bin, "docker", filepath.Join(bin, "saida"))
	comandoFalso(t, bin, "go", filepath.Join(bin, "saida"))
	t.Setenv("PATH", bin)
	f := &Forge{Dir: t.TempDir(), CacheDir: t.TempDir(), BuildWait: time.Minute}
	f.SetContext(esp, nil, nil) // sem fallback: uma única tentativa de generate

	missao, cancel := context.WithCancel(context.Background())
	cancel() // a missão já parou ANTES de a forja rodar

	raw := json.RawMessage(`{"name":"forja-teste-ctx","purpose":"programa de teste da regra de finalizacao"}`)
	_, err := f.Run(missao, raw)

	if !esp.chamado {
		t.Fatal("a forja não chegou a chamar a LLM — abortou cedo pelo ctx da missão (regressão: forja não finaliza se a missão para)")
	}
	if esp.ctxErr != nil {
		t.Errorf("a forja chamou a LLM com contexto cancelado (%v) — deveria usar um contexto próprio, vivo", esp.ctxErr)
	}
	if err == nil {
		t.Error("esperava o erro da LLM recusada (seguir o fluxo normal da forja)")
	}
	if errors.Is(err, context.Canceled) {
		t.Errorf("Run devolveu context.Canceled — o cancelamento da missão ainda está matando a forja: %v", err)
	}
}
