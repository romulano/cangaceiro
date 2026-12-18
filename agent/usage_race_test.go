package agent

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"

	"cangaceiro/llm"
)

func TestUsageConcorrente(t *testing.T) {
	var n atomic.Int64
	b := &UsageBudget{LimitPct: 50, Every: 3, Read: func(context.Context) (float64, error) { return float64(n.Add(1) % 40), nil }}
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	if err := b.begin(ctx, cancel, quiet); err != nil {
		t.Fatal(err)
	}
	c := b.wrap(&lockedChatter{})
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				c.Chat(ctx, nil, nil)
			}
		}()
	}
	wg.Wait()
}

type lockedChatter struct {
	mu sync.Mutex
	n  int
}

func (c *lockedChatter) Chat(context.Context, []llm.Message, []llm.Tool) (llm.Message, string, error) {
	c.mu.Lock()
	c.n++
	c.mu.Unlock()
	return llm.Message{}, "", nil
}
