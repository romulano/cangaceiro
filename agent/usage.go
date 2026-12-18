package agent

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"cangaceiro/llm"
)

var ErrUsageLimit = errors.New("limite de uso do plano atingido")

const usageMaxReadFailures = 3

type UsageBudget struct {
	LimitPct float64
	Every    int
	StartPct float64
	HasStart bool
	Read     func(ctx context.Context) (float64, error)
	OnStart  func(pct float64)
	OnRead   func(pct float64)

	mu       sync.Mutex
	calls    atomic.Int64
	failures int
	stopAt   float64
	cancel   context.CancelCauseFunc
	notef    func(format string, args ...any)
}

func (b *UsageBudget) StopAt() float64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.stopAt
}

func (b *UsageBudget) read(ctx context.Context) (float64, error) {
	rctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	pct, err := b.Read(rctx)
	if err == nil && b.OnRead != nil {
		b.OnRead(pct)
	}
	return pct, err
}

func (b *UsageBudget) rebase(pct float64) {
	b.StartPct, b.HasStart = pct, true
	b.stopAt = pct + b.LimitPct
	if b.OnStart != nil {
		b.OnStart(pct)
	}
}

func (b *UsageBudget) limitErr(pct float64) error {
	return fmt.Errorf("%w: %.1f%% usado ≥ %.1f%% (início %.1f%% + limite %.1f%%)", ErrUsageLimit, pct, b.stopAt, b.StartPct, b.LimitPct)
}

func (b *UsageBudget) begin(ctx context.Context, cancel context.CancelCauseFunc, notef func(string, ...any)) error {
	if b.Read == nil {
		return fmt.Errorf("limite de uso: sem leitor de uso configurado")
	}
	if b.Every <= 0 {
		b.Every = 5
	}
	b.cancel, b.notef = cancel, notef
	pct, err := b.read(ctx)
	if err != nil {
		return fmt.Errorf("limite de uso: não consegui ler a %% atual do plano no gateway: %w", err)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case !b.HasStart:
		b.rebase(pct)
		notef("\033[36m[uso] plano em %.1f%% ao iniciar · limite da missão +%.1f%% → para em %.1f%% (confere a cada %d chamadas ao LLM)\033[0m\n", pct, b.LimitPct, b.stopAt, b.Every)
	case pct < b.StartPct:
		b.rebase(pct)
		notef("\033[36m[uso] o plano renovou desde o início da missão (agora %.1f%%) · nova base → para em %.1f%%\033[0m\n", pct, b.stopAt)
	default:
		b.stopAt = b.StartPct + b.LimitPct
		notef("\033[36m[uso] retomando: base %.1f%% · agora %.1f%% · para em %.1f%% (confere a cada %d chamadas ao LLM)\033[0m\n", b.StartPct, pct, b.stopAt, b.Every)
	}
	if pct >= b.stopAt {
		return b.limitErr(pct)
	}
	return nil
}

func (b *UsageBudget) tick(ctx context.Context) {
	if b.calls.Add(1)%int64(b.Every) != 0 || ctx.Err() != nil {
		return
	}
	if !b.mu.TryLock() {
		return
	}
	defer b.mu.Unlock()
	pct, err := b.read(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		b.failures++
		b.notef("\033[33m[uso] ⚠ não consegui ler o uso do plano (%d/%d): %v\033[0m\n", b.failures, usageMaxReadFailures, err)
		if b.failures >= usageMaxReadFailures {
			b.notef("\033[33m[uso] ⏹ %d leituras seguidas falharam — missão parada para não estourar o limite às cegas\033[0m\n", b.failures)
			b.cancel(fmt.Errorf("%w: o uso do plano ficou ilegível (%v)", ErrUsageLimit, err))
		}
		return
	}
	b.failures = 0
	if pct < b.StartPct {
		b.rebase(pct)
		b.notef("\033[36m[uso] o plano renovou (agora %.1f%%) · nova base → para em %.1f%%\033[0m\n", pct, b.stopAt)
		return
	}
	if pct >= b.stopAt {
		b.notef("\n\033[33m[uso] ⏹ plano em %.1f%% — atingiu o limite da missão (%.1f%%). Parando.\033[0m\n", pct, b.stopAt)
		b.cancel(b.limitErr(pct))
		return
	}
	b.notef("\033[90m[uso] plano em %.1f%% · para em %.1f%%\033[0m\n", pct, b.stopAt)
}

type usageChatter struct {
	inner  llm.Chatter
	budget *UsageBudget
}

func (u *usageChatter) Chat(ctx context.Context, messages []llm.Message, tools []llm.Tool) (llm.Message, string, error) {
	msg, raw, err := u.inner.Chat(ctx, messages, tools)
	u.budget.tick(ctx)
	return msg, raw, err
}

func (b *UsageBudget) wrap(c llm.Chatter) llm.Chatter {
	if c == nil {
		return nil
	}
	return &usageChatter{inner: c, budget: b}
}
