package ponte

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cangaceiro/store"
)

func novaAPI(t *testing.T, situacao string, comAchado bool) (*API, string, string) {
	t.Helper()
	f, id := novaFonte(t, situacao, comAchado)
	db, err := store.OpenDB(filepath.Join(t.TempDir(), "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	a := Nova(f, store.OpenPonte(db), io.Discard)
	_, tk, err := a.Servicos.Criar("ensino")
	if err != nil {
		t.Fatal(err)
	}
	return a, id, tk
}

func pedir(h http.Handler, metodo, rota, auth string) (int, string) {
	r := httptest.NewRequest(metodo, rota, nil)
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func TestAPI(t *testing.T) {
	a, id, tk := novaAPI(t, store.TaskDone, true)
	h := a.Rotas()
	casos := []struct {
		metodo, rota, auth string
		st                 int
		contem             string
	}{
		{"GET", "/v1/saude", "", 200, `"ok":true`},
		{"GET", "/v1/missoes", "", 401, "nao_autorizado"},
		{"GET", "/v1/missoes", "Bearer errado", 401, "nao_autorizado"},
		{"GET", "/v1/missoes", tk, 401, "nao_autorizado"},
		{"GET", "/v1/missoes/" + id, "", 401, "nao_autorizado"},
		{"GET", "/v1/missoes?token=" + tk, "", 401, "nao_autorizado"},
		{"GET", "/v1/missoes", "Bearer " + tk, 200, id},
		{"GET", "/v1/missoes/" + id, "Bearer " + tk, 200, "[SEGREDO-1]"},
		{"GET", "/v1/missoes/nada", "Bearer " + tk, 404, "nao_encontrada"},
		{"POST", "/v1/missoes", "Bearer " + tk, 405, "metodo_invalido"},
		{"GET", "/", "", 404, "rota_inexistente"},
		{"GET", "/api/tasks", "Bearer " + tk, 404, "rota_inexistente"},
		{"GET", "/api/traffic", "Bearer " + tk, 404, "rota_inexistente"},
	}
	for _, c := range casos {
		st, corpo := pedir(h, c.metodo, c.rota, c.auth)
		if st != c.st || !strings.Contains(corpo, c.contem) || !json.Valid([]byte(corpo)) {
			t.Errorf("%s %s: %d %.200s; queria %d com %q", c.metodo, c.rota, st, corpo, c.st, c.contem)
		}
	}
	l, err := a.Servicos.Listar()
	if err != nil || len(l) != 1 || l[0].UltimaMissao != id || l[0].UltimoAcesso == "" {
		t.Errorf("acesso não registrado: %+v %v", l, err)
	}
	if ok, err := a.Servicos.Revogar(l[0].ID); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if st, _ := pedir(h, "GET", "/v1/missoes", "Bearer "+tk); st != 401 {
		t.Errorf("token revogado ainda vale: %d", st)
	}
}

func TestAPIRecusaMissao(t *testing.T) {
	for _, c := range []struct {
		situacao string
		achado   bool
		cod      string
	}{{store.TaskDone, false, "sem_achados"}, {store.TaskRunning, true, "em_andamento"}} {
		a, id, tk := novaAPI(t, c.situacao, c.achado)
		if st, corpo := pedir(a.Rotas(), "GET", "/v1/missoes/"+id, "Bearer "+tk); st != 422 || !strings.Contains(corpo, c.cod) {
			t.Errorf("%s: %d %s", c.cod, st, corpo)
		}
		if _, corpo := pedir(a.Rotas(), "GET", "/v1/missoes", "Bearer "+tk); strings.Contains(corpo, id) {
			t.Errorf("%s: missão listada: %s", c.cod, corpo)
		}
	}
}

func TestMontarUmaPorVez(t *testing.T) {
	a, id, _ := novaAPI(t, store.TaskDone, true)
	a.vez <- struct{}{}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := a.Montar(ctx, id); err == nil {
		t.Fatal("montou com outra em curso")
	}
	<-a.vez
	if _, err := a.Montar(context.Background(), id); err != nil {
		t.Fatal(err)
	}
}

func TestEscutar(t *testing.T) {
	for e, ok := range map[string]bool{"127.0.0.1:8798": true, "172.31.90.1:8798": true, "[::1]:80": true,
		":8798": false, "0.0.0.0:8798": false, "[::]:80": false, "localhost:80": false, "127.0.0.1": false} {
		if err := enderecoValido(e); (err == nil) != ok {
			t.Errorf("%s: %v", e, err)
		}
	}
	a, _, _ := novaAPI(t, store.TaskDone, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.Escutar(ctx, "127.0.0.1:18798, 0.0.0.0:18799, 192.0.2.1:18798")
	no := time.Now().Add(3 * time.Second)
	for time.Now().Before(no) && (a.Escutas()[0].Erro != "" || a.Escutas()[2].Erro == "abrindo") {
		time.Sleep(10 * time.Millisecond)
	}
	l := a.Escutas()
	if len(l) != 3 || l[0].Erro != "" || l[1].Erro == "" || l[2].Erro == "" {
		t.Fatalf("situação errada: %+v", l)
	}
	r, err := http.Get("http://127.0.0.1:18798/v1/saude")
	if err != nil || r.StatusCode != 200 {
		t.Fatal(err, r)
	}
	r.Body.Close()
}
