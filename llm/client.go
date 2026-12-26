package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type Chatter interface {
	Chat(ctx context.Context, messages []Message, tools []Tool) (Message, string, error)
}

type TransientError struct {
	Status int
	Err    error
	// RetryAfter, quando > 0, é o tempo que o servidor pediu para esperar antes
	// de tentar de novo (cabeçalho Retry-After em 429/503). O laço de retry o
	// honra no lugar do backoff exponencial.
	RetryAfter time.Duration
}

func (e *TransientError) Error() string {
	if e.Status > 0 {
		return fmt.Sprintf("LLM %d (transitório): %v", e.Status, e.Err)
	}
	return fmt.Sprintf("LLM indisponível (transitório): %v", e.Err)
}

func (e *TransientError) Unwrap() error { return e.Err }

func IsTransient(err error) bool {
	var te *TransientError
	return errors.As(err, &te)
}

type ctxKey int

const (
	ckCacheKey ctxKey = iota
	ckUsageSink
)

// WithCacheKey marca o contexto com uma chave de cache de prompt (p.ex. o id da
// missão): o Client a envia como prompt_cache_key, isolando o cache por missão.
func WithCacheKey(ctx context.Context, key string) context.Context {
	if key == "" {
		return ctx
	}
	return context.WithValue(ctx, ckCacheKey, key)
}

func cacheKeyFromCtx(ctx context.Context) string {
	if v, ok := ctx.Value(ckCacheKey).(string); ok {
		return v
	}
	return ""
}

// WithUsageSink registra uma função chamada a cada resposta BEM-SUCEDIDA com o
// uso de tokens (inclui cached_tokens), para medição por missão.
func WithUsageSink(ctx context.Context, sink func(TokenUsage)) context.Context {
	if sink == nil {
		return ctx
	}
	return context.WithValue(ctx, ckUsageSink, sink)
}

func usageSinkFromCtx(ctx context.Context) func(TokenUsage) {
	if v, ok := ctx.Value(ckUsageSink).(func(TokenUsage)); ok {
		return v
	}
	return nil
}

type Client struct {
	BaseURL   string
	Token     string
	Model     string
	Effort    string
	MaxTokens int
	// ContextK é a janela de contexto do modelo em milhares de tokens (campo
	// context_k do perfil). >0 faz o cliente CORTAR o histórico mais antigo para
	// caber, preservando o pareamento tool_calls→tool. 0 = sem corte.
	ContextK int
	Timeout  time.Duration
	HTTP     *http.Client

	Name    string
	Retries int
	Backoff time.Duration

	// Prioridade marca as chamadas deste cliente como prioritárias no gateway
	// (arauto): manda o header X-Arauto-Prioridade, que roteia a chamada para o
	// pool paralelo dedicado (ARAUTO_PRIORITARIAS), separado da fila comum. A
	// forja usa isto para não ficar atrás dos workers da missão na fila.
	Prioridade bool
}

func New(baseURL, token, model string) *Client {
	return &Client{
		BaseURL:   strings.TrimRight(baseURL, "/"),
		Token:     token,
		Model:     model,
		MaxTokens: 16384,
		Timeout:   10 * time.Minute,
		HTTP:      &http.Client{},
	}
}

func (c *Client) retries() int {
	if c.Retries < 0 {
		return 0
	}
	if c.Retries == 0 {
		return 2
	}
	return c.Retries
}

func (c *Client) backoff() time.Duration {
	if c.Backoff < 0 {
		return 0
	}
	if c.Backoff == 0 {
		return 600 * time.Millisecond
	}
	return c.Backoff
}

func (c *Client) label() string {
	if strings.TrimSpace(c.Name) != "" {
		return c.Name
	}
	if strings.TrimSpace(c.Model) != "" {
		return c.Model
	}
	return c.BaseURL
}

func (c *Client) Chat(ctx context.Context, messages []Message, tools []Tool) (Message, string, error) {
	messages = c.trimToContext(messages)
	body, err := json.Marshal(chatRequest{
		Model:           c.Model,
		Messages:        messages,
		Tools:           tools,
		MaxTokens:       c.MaxTokens,
		ReasoningEffort: c.Effort,
		PromptCacheKey:  cacheKeyFromCtx(ctx),
	})
	if err != nil {
		return Message{}, "", err
	}

	attempts := c.retries() + 1
	var lastErr error
	var retryAfter time.Duration
	for attempt := 0; attempt < attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return Message{}, "", err
		}
		if attempt > 0 {
			if retryAfter > 0 {
				// O servidor pediu explicitamente Retry-After: respeita-o em vez
				// do backoff (evita martelar um 429/503 antes da janela pedida).
				if !sleepFor(ctx, retryAfter) {
					return Message{}, "", ctx.Err()
				}
			} else if !sleepBackoff(ctx, c.backoff(), attempt) {
				return Message{}, "", ctx.Err()
			}
		}
		msg, finish, transient, err := c.chatOnce(ctx, body)
		if err == nil {
			return msg, finish, nil
		}
		lastErr = err
		if !transient {
			return Message{}, "", err
		}
		retryAfter = 0
		var te *TransientError
		if errors.As(err, &te) {
			retryAfter = te.RetryAfter
		}
	}
	if te, ok := lastErr.(*TransientError); ok {
		return Message{}, "", te
	}
	return Message{}, "", &TransientError{Err: lastErr}
}

func (c *Client) chatOnce(ctx context.Context, body []byte) (msg Message, finish string, transient bool, err error) {
	cctx := ctx
	if c.Timeout > 0 {
		var cancel context.CancelFunc
		cctx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}

	req, err := http.NewRequestWithContext(cctx, http.MethodPost, c.BaseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return Message{}, "", false, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	if c.Prioridade {
		req.Header.Set("X-Arauto-Prioridade", "1")
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return Message{}, "", false, ctx.Err()
		}
		return Message{}, "", true, &TransientError{Err: fmt.Errorf("não consegui falar com o LLM em %s: %w", c.BaseURL, err)}
	}
	defer resp.Body.Close()

	raw, readErr := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		detail := strings.TrimSpace(string(raw))
		var parsed chatResponse
		if json.Unmarshal(raw, &parsed) == nil && parsed.Error != nil {
			detail = parsed.Error.Error()
		}
		e := fmt.Errorf("LLM %d: %s", resp.StatusCode, detail)
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			return Message{}, "", true, &TransientError{
				Status:     resp.StatusCode,
				Err:        e,
				RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After")),
			}
		}
		return Message{}, "", false, e
	}

	// Erro ao ler um corpo 200: o stream foi cortado no meio (conexão/proxy
	// caiu). Tratar como transitório e tentar de novo — descartar o erro aqui
	// transformava uma resposta truncada num erro permanente de parse.
	if readErr != nil {
		return Message{}, "", true, &TransientError{
			Status: resp.StatusCode,
			Err:    fmt.Errorf("resposta do LLM truncada (corpo interrompido): %w", readErr),
		}
	}

	var parsed chatResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return Message{}, "", false, fmt.Errorf("resposta do LLM ilegível: %w", err)
	}
	if parsed.Error != nil {
		return Message{}, "", false, parsed.Error
	}
	if len(parsed.Choices) == 0 {
		return Message{}, "", true, &TransientError{Status: resp.StatusCode, Err: fmt.Errorf("o LLM não devolveu nenhuma escolha")}
	}
	if parsed.Usage != nil {
		if sink := usageSinkFromCtx(ctx); sink != nil {
			sink(*parsed.Usage)
		}
	}
	return parsed.Choices[0].Message, parsed.Choices[0].FinishReason, false, nil
}

func sleepBackoff(ctx context.Context, base time.Duration, attempt int) bool {
	if base <= 0 {
		return ctx.Err() == nil
	}
	d := base << (attempt - 1)
	j := time.Duration(rand.Int63n(int64(d/2) + 1))
	d = d - d/4 + j
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// sleepFor dorme exatamente d (respeitando o cancelamento do contexto), com um
// teto de proteção: um Retry-After absurdo não deve travar o worker por horas.
func sleepFor(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	if d > 2*time.Minute {
		d = 2 * time.Minute
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// parseRetryAfter lê o cabeçalho Retry-After (RFC 7231): ou um número de
// segundos (delta), ou uma data HTTP. Devolve 0 quando ausente/ilegível/no
// passado — aí o laço de retry cai no backoff normal.
func parseRetryAfter(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs <= 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if ts, err := http.ParseTime(v); err == nil {
		if d := time.Until(ts); d > 0 {
			return d
		}
	}
	return 0
}

func IsEmptyResponse(msg Message, finish string) bool {
	return strings.TrimSpace(msg.Content) == "" && len(msg.ToolCalls) == 0
}
