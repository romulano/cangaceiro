package tool

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestOOBCollectorCapturaEConsulta(t *testing.T) {
	m := &OOB{Addr: "127.0.0.1"}
	url := &OOBUrl{M: m}
	poll := &OOBPoll{M: m}

	out, err := url.Run(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	base := m.base
	if base == "" || !strings.Contains(out, base) {
		t.Fatalf("base não reportada: %q / %q", base, out)
	}

	// dispara uma interação no coletor
	resp, err := http.Get(base + "/marcador123?x=1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	time.Sleep(50 * time.Millisecond)

	got, err := poll.Run(context.Background(), json.RawMessage(`{"since":0,"contains":"marcador123"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "marcador123") {
		t.Fatalf("poll não trouxe o hit: %q", got)
	}
	// filtro que não casa não retorna o hit
	none, _ := poll.Run(context.Background(), json.RawMessage(`{"since":0,"contains":"inexistente"}`))
	if strings.Contains(none, "marcador123") {
		t.Fatalf("filtro falhou, trouxe hit indevido: %q", none)
	}
}
