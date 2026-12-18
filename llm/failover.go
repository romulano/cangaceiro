package llm

import (
	"context"
	"fmt"
	"io"
)

type FailoverClient struct {
	Clients []*Client
	Out     io.Writer
}

func NewFailover(out io.Writer, clients ...*Client) *FailoverClient {
	var cs []*Client
	for _, c := range clients {
		if c != nil {
			cs = append(cs, c)
		}
	}
	if len(cs) == 0 {
		return nil
	}
	return &FailoverClient{Clients: cs, Out: out}
}

func (f *FailoverClient) notef(format string, a ...any) {
	if f.Out != nil {
		fmt.Fprintf(f.Out, format, a...)
	}
}

func (f *FailoverClient) Chat(ctx context.Context, messages []Message, tools []Tool) (Message, string, error) {
	n := len(f.Clients)
	var (
		lastMsg    Message
		lastFinish string
		lastErr    error
	)
	for i, c := range f.Clients {
		if err := ctx.Err(); err != nil {
			return Message{}, "", err
		}
		msg, finish, err := c.Chat(ctx, messages, tools)
		lastMsg, lastFinish, lastErr = msg, finish, err

		if err != nil {
			if !IsTransient(err) || ctx.Err() != nil {
				return msg, finish, err
			}
			if i < n-1 {
				f.notef("\033[36m[rede]\033[0m LLM %q engasgou (%v) → trocando para %q\n", c.label(), err, f.Clients[i+1].label())
				continue
			}
			return msg, finish, err
		}
		if IsEmptyResponse(msg, finish) && i < n-1 {
			f.notef("\033[36m[rede]\033[0m LLM %q devolveu resposta vazia → trocando para %q\n", c.label(), f.Clients[i+1].label())
			continue
		}
		return msg, finish, nil
	}
	return lastMsg, lastFinish, lastErr
}
