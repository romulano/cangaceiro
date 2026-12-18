package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"cangaceiro/integ"
	"cangaceiro/store"
)

func (s *Server) integrationsReady(w http.ResponseWriter) bool {
	if s.Integrations == nil || s.Integrations.Store == nil {
		writeJSON(w, 503, map[string]string{"error": "integrações indisponíveis"})
		return false
	}
	return true
}

// GET /api/integrations → conexões (sem token) e o catálogo combinado.
func (s *Server) handleIntegrations(w http.ResponseWriter, r *http.Request) {
	if !s.integrationsReady(w) {
		return
	}
	writeJSON(w, 200, map[string]any{
		"schema":      store.IntegrationSchemaVersion,
		"connections": s.Integrations.Store.List(),
		"catalog":     s.Integrations.Catalog(),
		"active":      s.Integrations.Active(),
	})
}

// POST /api/integrations/connect {url, token?, id?, nome?, limpar_token?} — testa
// GET <url>/catalogo e só salva se o sistema responder no contrato.
func (s *Server) handleIntegrationConnect(w http.ResponseWriter, r *http.Request) {
	if !s.integrationsReady(w) {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req integ.ConnectReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.URL) == "" {
		writeJSON(w, 400, map[string]string{"error": "informe url"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	c, err := s.Integrations.Connect(ctx, req)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, c)
}

// POST /api/integrations/test {id} — relê o catálogo agora.
func (s *Server) handleIntegrationTest(w http.ResponseWriter, r *http.Request) {
	if !s.integrationsReady(w) {
		return
	}
	id := s.idBody(w, r)
	if id == "" {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	err := s.Integrations.Refresh(ctx, id)
	c, _ := s.Integrations.Store.Get(id)
	c.Token = ""
	if err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error(), "connection": c})
		return
	}
	writeJSON(w, 200, map[string]any{"status": "ok", "connection": c})
}

func (s *Server) handleIntegrationToggle(w http.ResponseWriter, r *http.Request) {
	if !s.integrationsReady(w) {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req struct {
		ID      string `json:"id"`
		Enabled bool   `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ID) == "" {
		writeJSON(w, 400, map[string]string{"error": "informe id"})
		return
	}
	if !s.Integrations.Store.SetEnabled(req.ID, req.Enabled) {
		writeJSON(w, 404, map[string]string{"error": "integração não encontrada"})
		return
	}
	writeJSON(w, 200, map[string]any{"status": "ok", "enabled": req.Enabled})
}

func (s *Server) handleIntegrationDelete(w http.ResponseWriter, r *http.Request) {
	if !s.integrationsReady(w) {
		return
	}
	if id := s.idBody(w, r); id != "" {
		if s.Integrations.Store.Delete(id) {
			writeJSON(w, 200, map[string]string{"status": "removida"})
			return
		}
		writeJSON(w, 404, map[string]string{"error": "integração não encontrada"})
	}
}

// GET /api/integrations/items?framework=&version=&language=&language_version=&local=&q=&refuted=1
// — a MESMA consulta ao vivo que o agente faz.
func (s *Server) handleIntegrationItems(w http.ResponseWriter, r *http.Request) {
	if !s.integrationsReady(w) {
		return
	}
	q := r.URL.Query()
	lookup := store.IntegrationQuery{
		Framework: q.Get("framework"), FrameworkVersion: q.Get("version"),
		Language: q.Get("language"), LanguageVersion: q.Get("language_version"),
		Local: q.Get("local"), Text: q.Get("q"), IncludeRefuted: q.Get("refuted") == "1",
	}
	if strings.TrimSpace(lookup.Framework+lookup.Language+lookup.Text) == "" {
		writeJSON(w, 400, map[string]string{"error": "informe ao menos framework, language ou q"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	items, warns := s.Integrations.Lookup(ctx, lookup)
	writeJSON(w, 200, map[string]any{"items": items, "warnings": warns})
}

// GET /api/integrations/item?id= → item + o texto exato que o worker recebe.
func (s *Server) handleIntegrationItem(w http.ResponseWriter, r *http.Request) {
	if !s.integrationsReady(w) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	it, err := s.Integrations.Get(ctx, r.URL.Query().Get("id"))
	if err != nil {
		writeJSON(w, 404, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"item": it, "agent_text": it.FormatFull()})
}

// GET /api/integrations/contract → o contrato que o sistema externo implementa.
func (s *Server) handleIntegrationContract(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"schema":            store.IntegrationSchemaVersion,
		"endpoints":         store.IntegrationEndpoints,
		"fields":            store.IntegrationFields,
		"example_catalog":   json.RawMessage(store.IntegrationExampleCatalog),
		"example_items":     json.RawMessage(store.IntegrationExampleItems),
		"refresh_minutes":   10,
		"cache_ttl_seconds": int(s.Integrations.TTL / time.Second),
	})
}
