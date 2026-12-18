package llm

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func okBody(text string) string {
	return fmt.Sprintf(`{"choices":[{"message":{"role":"assistant","content":%q},"finish_reason":"stop"}]}`, text)
}

func newTestClient(url string) *Client {
	c := New(url, "", "test")
	c.Backoff = 1 * time.Millisecond
	c.Timeout = 2 * time.Second
	return c
}

func TestChatRetriesTransient502ThenSucceeds(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) <= 2 {
			http.Error(w, "bad gateway", http.StatusBadGateway)
			return
		}
		w.Write([]byte(okBody("pong")))
	}))
	defer srv.Close()

	c := newTestClient(srv.URL)
	c.Retries = 3
	msg, _, err := c.Chat(context.Background(), []Message{{Role: "user", Content: "ping"}}, nil)
	if err != nil {
		t.Fatalf("deveria ter absorvido os 502 e sucedido: %v", err)
	}
	if msg.Content != "pong" {
		t.Errorf("content = %q", msg.Content)
	}
	if got := atomic.LoadInt32(&n); got != 3 {
		t.Errorf("esperava 3 tentativas (2 falhas + 1 ok), houve %d", got)
	}
}

func TestChatPermanent4xxDoesNotRetry(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&n, 1)
		http.Error(w, "nope", http.StatusBadRequest)
	}))
	defer srv.Close()

	c := newTestClient(srv.URL)
	c.Retries = 3
	_, _, err := c.Chat(context.Background(), nil, nil)
	if err == nil {
		t.Fatal("400 deveria retornar erro")
	}
	if IsTransient(err) {
		t.Errorf("400 não é transitório: %v", err)
	}
	if got := atomic.LoadInt32(&n); got != 1 {
		t.Errorf("4xx não deve retentar; tentativas = %d", got)
	}
}

func TestChatExhaustsReturnsTransient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	c := newTestClient(srv.URL)
	c.Retries = 2
	_, _, err := c.Chat(context.Background(), nil, nil)
	if err == nil || !IsTransient(err) {
		t.Fatalf("esgotado em 5xx deve ser TransientError, veio %v", err)
	}
}

func TestFailoverSwitchesOn5xx(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusBadGateway)
	}))
	defer bad.Close()
	var goodHits int32
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&goodHits, 1)
		w.Write([]byte(okBody("from-good")))
	}))
	defer good.Close()

	c1 := newTestClient(bad.URL)
	c1.Retries = 1
	c1.Name = "ruim"
	c2 := newTestClient(good.URL)
	c2.Name = "bom"
	fo := NewFailover(nil, c1, c2)
	msg, _, err := fo.Chat(context.Background(), nil, nil)
	if err != nil {
		t.Fatalf("failover deveria ter caído para o bom: %v", err)
	}
	if msg.Content != "from-good" {
		t.Errorf("content = %q (deveria vir do segundo LLM)", msg.Content)
	}
	if atomic.LoadInt32(&goodHits) != 1 {
		t.Errorf("o segundo LLM deveria ter sido chamado 1x")
	}
}

func TestFailoverSwitchesOnEmptyResponse(t *testing.T) {
	empty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":""},"finish_reason":"stop"}]}`))
	}))
	defer empty.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(okBody("real")))
	}))
	defer good.Close()

	c1 := newTestClient(empty.URL)
	c1.Retries = 0
	c2 := newTestClient(good.URL)
	fo := NewFailover(nil, c1, c2)
	msg, _, err := fo.Chat(context.Background(), nil, nil)
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if msg.Content != "real" {
		t.Errorf("resposta vazia deveria ter disparado troca de LLM; content = %q", msg.Content)
	}
}

func TestFailoverSingleClientUnchanged(t *testing.T) {
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(okBody("solo")))
	}))
	defer good.Close()
	fo := NewFailover(nil, newTestClient(good.URL))
	msg, _, err := fo.Chat(context.Background(), nil, nil)
	if err != nil || msg.Content != "solo" {
		t.Fatalf("cliente único deveria funcionar igual: msg=%q err=%v", msg.Content, err)
	}
}
