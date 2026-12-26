package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func novaBrute(o *options, cli *http.Client) (*brute, context.Context, context.CancelFunc) {
	ctx, stop := context.WithCancel(context.Background())
	b := &brute{o: o, client: cli, start: time.Now(), stop: stop}
	return b, ctx, stop
}

// Alvo que "aceita tudo" (200 para qualquer credencial) com -mc 200: o oráculo
// não separa acerto de falha. O controle negativo tem de derrubar todo candidato.
func TestControleNegativoDerrubaOraculoQueAceitaTudo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	o := &options{
		url: srv.URL, mode: "post-form", body: "u=^USER^&p=^PASS^",
		users: []string{"admin"}, passwords: []string{"a", "b", "c", "d"},
		threads: 1, timeout: 5 * time.Second,
		failCodes: map[int]bool{}, okCodes: map[int]bool{200: true}, failSize: -1,
	}
	b, ctx, stop := novaBrute(o, srv.Client())
	defer stop()
	runForm(ctx, b, len(o.users)*len(o.passwords))
	if len(b.found) != 0 {
		t.Fatalf("falso positivo: oráculo que aceita tudo gerou %d credencial(is): %v", len(b.found), b.found)
	}
}

// Alvo realmente fraco: só admin:secret muda a resposta. A auto-calibração
// (3 amostras) e o controle negativo têm de confirmar exatamente esse acerto.
func TestControleNegativoConfirmaAcertoReal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.FormValue("u") == "admin" && r.FormValue("p") == "secret" {
			w.WriteHeader(200)
			w.Write([]byte("BEMVINDO ao painel admin"))
			return
		}
		w.WriteHeader(200)
		w.Write([]byte("FALHA"))
	}))
	defer srv.Close()

	o := &options{
		url: srv.URL, mode: "post-form", body: "u=^USER^&p=^PASS^",
		users: []string{"admin"}, passwords: []string{"errada1", "secret", "errada2"},
		threads: 1, timeout: 5 * time.Second,
		failCodes: map[int]bool{}, okCodes: map[int]bool{}, failSize: -1,
	}
	b, ctx, stop := novaBrute(o, srv.Client())
	defer stop()
	b.calibrate(ctx, "admin")
	runForm(ctx, b, len(o.users)*len(o.passwords))
	if len(b.found) != 1 || b.found[0].user != "admin" || b.found[0].pass != "secret" {
		t.Fatalf("esperava só admin:secret confirmado, veio: %v", b.found)
	}
}
