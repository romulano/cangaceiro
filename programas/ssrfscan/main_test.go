package main

import "testing"

func TestRateLimitNaoViraAchado(t *testing.T) {
	s := &scanner{o: &options{}}
	s.baseline = []probeResult{{status: 404, length: 0, hash: "closed"}}

	got := s.classify(probeResult{status: 429, length: 12, hash: "abc", body: "Retry later"})
	if got != "" {
		t.Fatalf("429 do proxy foi classificado como achado: %q", got)
	}
	if s.rate.Load() != 1 {
		t.Fatalf("429 não foi contado como cobertura perdida: rate=%d", s.rate.Load())
	}

	s.classify(probeResult{status: 503, length: 5, hash: "d", body: "busy"})
	s.classify(probeResult{status: 509, length: 5, hash: "e", body: "bw"})
	if s.rate.Load() != 3 {
		t.Fatalf("503/509 não contados: rate=%d", s.rate.Load())
	}
}

func TestPortaAbertaContinuaSendoAchado(t *testing.T) {
	s := &scanner{o: &options{}}
	s.baseline = []probeResult{{status: 404, length: 0, hash: "closed"}}

	got := s.classify(probeResult{status: 200, length: 340, hash: "open", body: "<html>internal</html>"})
	if got == "" {
		t.Fatal("porta interna aberta (200) deixou de ser classificada como achado")
	}
	if s.rate.Load() != 0 {
		t.Fatalf("um 200 legítimo foi contado como rate limit: rate=%d", s.rate.Load())
	}
}
