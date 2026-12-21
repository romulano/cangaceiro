package roe

import (
	"testing"
	"time"
)

func TestNilAndInactiveAllow(t *testing.T) {
	var r *RoE
	if ok, _ := r.Check(time.Now(), "bash", "{}", nil); !ok {
		t.Error("RoE nil devia permitir")
	}
	empty := &RoE{}
	if empty.Active() {
		t.Error("RoE vazio não é ativo")
	}
	if ok, _ := empty.Check(time.Now(), "bash", "{}", nil); !ok {
		t.Error("RoE vazio devia permitir")
	}
}

func TestTimeWindow(t *testing.T) {
	r := &RoE{Windows: []Window{{Days: []string{"mon"}, Start: "09:00", End: "18:00", TZ: "UTC"}}}
	r.hostHits = map[string][]time.Time{}
	sundayNoon := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC) // 2026-12-20 é domingo
	if ok, _ := r.Check(sundayNoon, "http_request", "{}", nil); ok {
		t.Error("domingo devia estar fora da janela (só mon)")
	}
	mondayNoon := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC) // 2026-12-21 é segunda
	if ok, reason := r.Check(mondayNoon, "http_request", "{}", nil); !ok {
		t.Errorf("segunda ao meio-dia devia permitir: %s", reason)
	}
	mondayNight := time.Date(2026, 12, 21, 22, 0, 0, 0, time.UTC)
	if ok, _ := r.Check(mondayNight, "http_request", "{}", nil); ok {
		t.Error("segunda 22h devia estar fora (09-18)")
	}
}

func TestExcludePaths(t *testing.T) {
	r := &RoE{ExcludePaths: []string{"/admin/delete", "/api/*/purge"}}
	r.hostHits = map[string][]time.Time{}
	now := time.Now()
	if ok, reason := r.Check(now, "http_request", `{"url":"http://alvo/admin/delete?id=1"}`, nil); ok {
		t.Errorf("devia bloquear caminho excluído; reason=%s", reason)
	}
	if ok, _ := r.Check(now, "http_request", `{"url":"http://alvo/api/v1/purge"}`, nil); ok {
		t.Error("devia bloquear caminho com wildcard")
	}
	if ok, _ := r.Check(now, "http_request", `{"url":"http://alvo/user/1"}`, nil); !ok {
		t.Error("caminho permitido devia passar")
	}
}

func TestExcludeParams(t *testing.T) {
	r := &RoE{ExcludeParams: []string{"csrf_token"}}
	r.hostHits = map[string][]time.Time{}
	now := time.Now()
	if ok, _ := r.Check(now, "bash", `{"command":"curl -d 'csrf_token=abc&x=1' http://alvo"}`, nil); ok {
		t.Error("devia bloquear param excluído")
	}
	if ok, _ := r.Check(now, "bash", `{"command":"curl http://alvo/x"}`, nil); !ok {
		t.Error("sem o param, devia passar")
	}
}

func TestRateLimitPerHost(t *testing.T) {
	r := &RoE{RatePerHostMin: 2}
	r.hostHits = map[string][]time.Time{}
	now := time.Now()
	h := []string{"10.0.0.5"}
	if ok, _ := r.Check(now, "http_request", "{}", h); !ok {
		t.Fatal("1ª devia passar")
	}
	if ok, _ := r.Check(now, "http_request", "{}", h); !ok {
		t.Fatal("2ª devia passar")
	}
	if ok, reason := r.Check(now, "http_request", "{}", h); ok {
		t.Errorf("3ª devia bater no teto; reason=%s", reason)
	}
	// outro host não é afetado
	if ok, _ := r.Check(now, "http_request", "{}", []string{"10.0.0.9"}); !ok {
		t.Error("outro host devia passar")
	}
	// passado 1 min, libera
	if ok, _ := r.Check(now.Add(61*time.Second), "http_request", "{}", h); !ok {
		t.Error("após 1 min devia liberar")
	}
}

func TestDescribe(t *testing.T) {
	r := &RoE{Windows: []Window{{Start: "09:00", End: "18:00"}}, RateGlobalMin: 300, ExcludePaths: []string{"/x"}}
	d := r.Describe()
	if d == "" {
		t.Fatal("descrição vazia")
	}
}
