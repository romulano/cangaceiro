package llm

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func srv(t *testing.T, status int, body string) (*httptest.Server, *int32) {
	t.Helper()
	var hits int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	t.Cleanup(s.Close)
	return s, &hits
}

func cl(name, url string) *Client {
	c := New(url, "", "model-"+name)
	c.Name = name
	c.Retries = -1
	return c
}

func TestFailoverTransientFallsOver(t *testing.T) {
	a, ah := srv(t, http.StatusBadGateway, `{"error":{"message":"502"}}`)
	b, bh := srv(t, 200, okBody("resposta-do-B"))
	f := NewFailover(io.Discard, cl("A", a.URL), cl("B", b.URL))

	msg, _, err := f.Chat(context.Background(), []Message{{Role: "user", Content: "oi"}}, nil)
	if err != nil {
		t.Fatalf("esperava sucesso após o rodízio, veio erro: %v", err)
	}
	if msg.Content != "resposta-do-B" {
		t.Errorf("esperava a resposta do B, veio %q", msg.Content)
	}
	if atomic.LoadInt32(ah) != 1 || atomic.LoadInt32(bh) != 1 {
		t.Errorf("A deveria ter sido tentado 1x (%d) e B 1x (%d)", *ah, *bh)
	}
}

func TestFailoverPermanentAborts(t *testing.T) {
	a, ah := srv(t, http.StatusBadRequest, `{"error":{"message":"400 payload"}}`)
	b, bh := srv(t, 200, okBody("nunca"))
	f := NewFailover(io.Discard, cl("A", a.URL), cl("B", b.URL))

	_, _, err := f.Chat(context.Background(), []Message{{Role: "user", Content: "oi"}}, nil)
	if err == nil {
		t.Fatal("4xx é permanente: deveria abortar com erro, sem rodízio")
	}
	if atomic.LoadInt32(ah) != 1 || atomic.LoadInt32(bh) != 0 {
		t.Errorf("A 1x (%d) e B NÃO deveria ter sido tentado (%d)", *ah, *bh)
	}
}

func TestFailoverEmptyResponseFallsOver(t *testing.T) {
	a, _ := srv(t, 200, `{"choices":[{"message":{"role":"assistant","content":""},"finish_reason":"stop"}]}`)
	b, bh := srv(t, 200, okBody("do-B"))
	f := NewFailover(io.Discard, cl("A", a.URL), cl("B", b.URL))

	msg, _, err := f.Chat(context.Background(), []Message{{Role: "user", Content: "oi"}}, nil)
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if msg.Content != "do-B" {
		t.Errorf("resposta vazia de A deveria cair para B; veio %q", msg.Content)
	}
	if atomic.LoadInt32(bh) != 1 {
		t.Errorf("B deveria ter sido tentado 1x, veio %d", *bh)
	}
}

func TestFailoverAllTransientReturnsError(t *testing.T) {
	a, ah := srv(t, http.StatusBadGateway, `{"error":{"message":"502"}}`)
	b, bh := srv(t, http.StatusServiceUnavailable, `{"error":{"message":"503"}}`)
	f := NewFailover(io.Discard, cl("A", a.URL), cl("B", b.URL))

	_, _, err := f.Chat(context.Background(), []Message{{Role: "user", Content: "oi"}}, nil)
	if err == nil {
		t.Fatal("todos engasgaram: deveria devolver erro transitório do último")
	}
	if !IsTransient(err) {
		t.Errorf("o erro final deveria ser transitório, veio %v", err)
	}
	if atomic.LoadInt32(ah) != 1 || atomic.LoadInt32(bh) != 1 {
		t.Errorf("ambos deveriam ter sido tentados 1x (A=%d B=%d)", *ah, *bh)
	}
}

func TestFailoverSingleClient(t *testing.T) {
	a, ah := srv(t, 200, okBody("sozinho"))
	f := NewFailover(io.Discard, cl("A", a.URL))
	msg, _, err := f.Chat(context.Background(), []Message{{Role: "user", Content: "oi"}}, nil)
	if err != nil || msg.Content != "sozinho" {
		t.Fatalf("cliente único deveria responder direto; msg=%q err=%v", msg.Content, err)
	}
	if atomic.LoadInt32(ah) != 1 {
		t.Errorf("A 1x, veio %d", *ah)
	}
}
