package server

import (
	"encoding/json"
	"net/http"
	"strings"

	"cangaceiro/store"
)

func (s *Server) handlePlugins(w http.ResponseWriter, r *http.Request) {
	if s.Plugins == nil {
		writeJSON(w, 503, map[string]string{"error": "plugins indisponíveis"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		list := s.Plugins.List()
		writeJSON(w, 200, map[string]any{"plugins": list, "count": len(list), "enabled": s.Plugins.CountEnabled()})
	case http.MethodPost:
		var req store.Plugin
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "corpo inválido"})
			return
		}
		if strings.TrimSpace(req.Name) == "" {
			writeJSON(w, 400, map[string]string{"error": "informe o nome da ferramenta"})
			return
		}
		writeJSON(w, 201, s.Plugins.Add(req))
	default:
		writeJSON(w, 405, map[string]string{"error": "use GET ou POST"})
	}
}

func (s *Server) handlePluginUpdate(w http.ResponseWriter, r *http.Request) {
	if s.Plugins == nil {
		writeJSON(w, 503, map[string]string{"error": "plugins indisponíveis"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req store.Plugin
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ID) == "" {
		writeJSON(w, 400, map[string]string{"error": "informe id"})
		return
	}
	if pl, ok := s.Plugins.Update(req.ID, req); ok {
		writeJSON(w, 200, pl)
		return
	}
	writeJSON(w, 404, map[string]string{"error": "plugin não encontrado"})
}

func (s *Server) handlePluginToggle(w http.ResponseWriter, r *http.Request) {
	if s.Plugins == nil {
		writeJSON(w, 503, map[string]string{"error": "plugins indisponíveis"})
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
	if s.Plugins.SetEnabled(req.ID, req.Enabled) {
		writeJSON(w, 200, map[string]any{"status": "ok", "enabled": req.Enabled})
		return
	}
	writeJSON(w, 404, map[string]string{"error": "plugin não encontrado"})
}

func (s *Server) handlePluginDelete(w http.ResponseWriter, r *http.Request) {
	if s.Plugins == nil {
		writeJSON(w, 503, map[string]string{"error": "plugins indisponíveis"})
		return
	}
	id := s.idBody(w, r)
	if id == "" {
		return
	}
	removed, builtin := s.Plugins.Delete(id)
	if removed {
		writeJSON(w, 200, map[string]string{"status": "removido"})
		return
	}
	if builtin {
		writeJSON(w, 409, map[string]string{"error": "ferramenta do catálogo não pode ser excluída — desabilite-a"})
		return
	}
	writeJSON(w, 404, map[string]string{"error": "plugin não encontrado"})
}
