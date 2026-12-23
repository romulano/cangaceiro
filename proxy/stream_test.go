package proxy

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Prova direta do conserto de 4.6: um corpo maior que o antigo corte de 10 MB
// chega INTEIRO ao cliente (sem corrupção silenciosa).
func TestProxyDeliversFullBodyNoCut(t *testing.T) {
	const n = 12 * 1024 * 1024 // 12 MiB > antigo maxBodyRead de 10 MiB
	big := bytes.Repeat([]byte("A"), n)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(big)
	}))
	defer origin.Close()

	p := New(nil, nil) // store nil: record() sai cedo; aqui só importa a entrega
	r := httptest.NewRequest(http.MethodGet, origin.URL+"/arquivo.bin", nil)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)

	if got := w.Body.Len(); got != n {
		t.Fatalf("corpo entregue tem %d bytes, esperava %d (corte reintroduzido?)", got, n)
	}
}

func TestCapSinkRetainsPrefixCountsTotal(t *testing.T) {
	s := &capSink{limit: 64 * 1024}
	payload := bytes.Repeat([]byte("x"), 200*1024)
	n, err := s.Write(payload)
	if err != nil || n != len(payload) {
		t.Fatalf("Write devolveu n=%d err=%v", n, err)
	}
	if len(s.prefix()) != 64*1024 {
		t.Errorf("prefixo tem %d, esperava 64KiB", len(s.prefix()))
	}
	if s.total != int64(len(payload)) {
		t.Errorf("total=%d, esperava %d", s.total, len(payload))
	}
	rec := recBody(s.prefix(), s.total)
	if !strings.Contains(rec, "truncado na gravação") || !strings.Contains(rec, "cliente recebeu o corpo inteiro") {
		t.Errorf("recBody devia marcar o corte: %q", rec[len(rec)-80:])
	}
}

func TestRecBodyNoMarkWhenComplete(t *testing.T) {
	b := []byte("corpo pequeno e completo")
	if got := recBody(b, int64(len(b))); got != string(b) {
		t.Errorf("corpo completo não devia ganhar aviso; got=%q", got)
	}
}
