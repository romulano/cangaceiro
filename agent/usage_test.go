package agent

import (
	"context"
	"errors"
	"testing"

	"cangaceiro/llm"
)

type seqReader struct {
	vals []float64
	errs []error
	i    int
}

func (s *seqReader) read(context.Context) (float64, error) {
	i := s.i
	s.i++
	if i < len(s.errs) && s.errs[i] != nil {
		return 0, s.errs[i]
	}
	if i >= len(s.vals) {
		return s.vals[len(s.vals)-1], nil
	}
	return s.vals[i], nil
}

type nopChatter struct{ n int }

func (c *nopChatter) Chat(context.Context, []llm.Message, []llm.Tool) (llm.Message, string, error) {
	c.n++
	return llm.Message{}, "", nil
}

func quiet(string, ...any) {}

func TestUsageParaNaSomaDoInicioComOLimite(t *testing.T) {
	r := &seqReader{vals: []float64{20, 22, 24.9, 25}}
	var saved float64 = -1
	b := &UsageBudget{LimitPct: 5, Every: 2, Read: r.read, OnStart: func(p float64) { saved = p }}
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	if err := b.begin(ctx, cancel, quiet); err != nil {
		t.Fatal(err)
	}
	if saved != 20 || b.StopAt() != 25 {
		t.Fatalf("base %v, para em %v; esperava 20 e 25", saved, b.StopAt())
	}
	inner := &nopChatter{}
	c := b.wrap(inner)
	for i := 0; i < 4; i++ {
		c.Chat(ctx, nil, nil)
	}
	if ctx.Err() != nil {
		t.Fatalf("parou cedo demais em %v%% (leituras: %d)", r.vals[r.i-1], r.i)
	}
	for i := 0; i < 2; i++ {
		c.Chat(ctx, nil, nil)
	}
	if !errors.Is(context.Cause(ctx), ErrUsageLimit) {
		t.Fatalf("deveria parar ao chegar em 25%%: causa %v", context.Cause(ctx))
	}
	if inner.n != 6 || r.i != 4 {
		t.Fatalf("chamadas %d, leituras %d; esperava 6 e 4 (1 inicial + a cada 2)", inner.n, r.i)
	}
}

func TestUsageRetomadaUsaABaseGravada(t *testing.T) {
	r := &seqReader{vals: []float64{26}}
	b := &UsageBudget{LimitPct: 5, Every: 5, StartPct: 20, HasStart: true, Read: r.read}
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	if err := b.begin(ctx, cancel, quiet); !errors.Is(err, ErrUsageLimit) {
		t.Fatalf("retomar já acima de 25%% deveria recusar: %v", err)
	}
}

func TestUsageRebaseQuandoOPlanoRenova(t *testing.T) {
	r := &seqReader{vals: []float64{30, 2}}
	b := &UsageBudget{LimitPct: 5, Every: 1, StartPct: 28, HasStart: true, Read: r.read}
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	if err := b.begin(ctx, cancel, quiet); err != nil {
		t.Fatal(err)
	}
	b.wrap(&nopChatter{}).Chat(ctx, nil, nil)
	if ctx.Err() != nil || b.StopAt() != 7 || b.StartPct != 2 {
		t.Fatalf("após renovar devia rebasear em 2%% → 7%%: start %v stop %v err %v", b.StartPct, b.StopAt(), ctx.Err())
	}
}

func TestUsageParaAposLeiturasFalharem(t *testing.T) {
	boom := errors.New("gateway fora")
	r := &seqReader{vals: []float64{10, 0, 0, 0}, errs: []error{nil, boom, boom, boom}}
	b := &UsageBudget{LimitPct: 5, Every: 1, Read: r.read}
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	if err := b.begin(ctx, cancel, quiet); err != nil {
		t.Fatal(err)
	}
	c := b.wrap(&nopChatter{})
	c.Chat(ctx, nil, nil)
	c.Chat(ctx, nil, nil)
	if ctx.Err() != nil {
		t.Fatal("duas falhas ainda não deveriam parar")
	}
	c.Chat(ctx, nil, nil)
	if !errors.Is(context.Cause(ctx), ErrUsageLimit) {
		t.Fatalf("três falhas seguidas deveriam parar: %v", context.Cause(ctx))
	}
}

func TestUsageNaoIniciaSemLeituraInicial(t *testing.T) {
	r := &seqReader{vals: []float64{0}, errs: []error{errors.New("404")}}
	b := &UsageBudget{LimitPct: 5, Read: r.read}
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	if err := b.begin(ctx, cancel, quiet); err == nil {
		t.Fatal("sem a % inicial a missão não deveria começar")
	}
}
