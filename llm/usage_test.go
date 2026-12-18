package llm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFetchUsage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Authorization") != "Bearer ok":
			w.WriteHeader(401)
			w.Write([]byte(`{"error":{"message":"token ausente ou errado"}}`))
		case r.URL.Path == "/v1/usage":
			w.Write([]byte(`{"percentual": 35.0, "janela": "Current week (all models)"}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	u, err := FetchUsage(context.Background(), srv.URL+"/v1/", "ok")
	if err != nil || u.Percent != 35 || u.Window != "Current week (all models)" {
		t.Fatalf("uso %+v err %v", u, err)
	}
	if _, err := FetchUsage(context.Background(), srv.URL+"/v1", "x"); err == nil || !strings.Contains(err.Error(), "token ausente") {
		t.Fatalf("esperava erro de token com a mensagem do gateway: %v", err)
	}
	if _, err := FetchUsage(context.Background(), srv.URL+"/outro", "ok"); err == nil {
		t.Fatal("rota sem /usage deveria falhar")
	}
}

func TestFetchUsageSemPercentual(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok": true}`))
	}))
	defer srv.Close()
	if _, err := FetchUsage(context.Background(), srv.URL, ""); err == nil {
		t.Fatal("200 sem o campo percentual não pode virar 0%")
	}
}
