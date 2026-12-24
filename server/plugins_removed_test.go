package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestRotasDePluginRemovidas é o freio de regressão da remoção da feature
// "Plugins" do painel: garante que as rotas /api/plugins* não existem mais
// (respondem 404, como qualquer caminho inexistente) e, ao mesmo tempo, que o
// corte foi CIRÚRGICO — as rotas vizinhas que permaneceram continuam
// registradas (respondem qualquer coisa MENOS 404). Server{} tem Token vazio
// (o auth deixa passar) e stores nil (os handlers protegem nil; não dão panic).
func TestRotasDePluginRemovidas(t *testing.T) {
	s := &Server{}
	h := s.Routes()

	// Sem header Origin e sem Sec-Fetch-Site, sameOriginRequest=true: o auth
	// libera a requisição e ela chega ao mux.
	do := func(method, path string) int {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(method, "http://127.0.0.1:8799"+path, nil)
		r.Host = "127.0.0.1:8799"
		h.ServeHTTP(rec, r)
		return rec.Code
	}

	// 1) Todas as rotas da feature removida devem dar 404.
	removidas := []struct{ method, path string }{
		{http.MethodGet, "/api/plugins"},
		{http.MethodPost, "/api/plugins"},
		{http.MethodPost, "/api/plugins/update"},
		{http.MethodPost, "/api/plugins/toggle"},
		{http.MethodPost, "/api/plugins/delete"},
	}
	for _, c := range removidas {
		if code := do(c.method, c.path); code != http.StatusNotFound {
			t.Errorf("%s %s: esperava 404 (rota removida), veio %d", c.method, c.path, code)
		}
	}

	// 2) Controle positivo: as rotas irmãs continuam servidas (≠ 404). Prova
	//    que removemos só o Plugins e não derrubamos o roteador inteiro.
	//    Escolhidas entre as que são seguras com stores nil (devolvem 503/200,
	//    nunca 404 nem panic).
	vivas := []string{
		"/api/programs",
		"/api/skills",
		"/api/experience",
		"/api/knowledge",
	}
	for _, p := range vivas {
		if code := do(http.MethodGet, p); code == http.StatusNotFound {
			t.Errorf("%s: a rota deveria continuar registrada, mas veio 404", p)
		}
	}
}
