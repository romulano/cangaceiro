package server

import (
	"encoding/json"
	"net/http"
	"strings"

	"cangaceiro/store"
)

func (s *Server) handleExperience(w http.ResponseWriter, r *http.Request) {
	if s.Experience == nil {
		writeJSON(w, 503, map[string]string{"error": "base de experiência indisponível"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, 200, map[string]any{
			"experience": s.Experience.List(),
			"count":      s.Experience.Count(),
			"enabled":    s.Experience.CountEnabled(),
		})
	case http.MethodPost:
		var req store.Experience
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "corpo inválido"})
			return
		}
		if strings.TrimSpace(req.Title) == "" && strings.TrimSpace(req.Technique) == "" {
			writeJSON(w, 400, map[string]string{"error": "informe ao menos título ou técnica"})
			return
		}
		if strings.TrimSpace(req.Source) == "" {
			req.Source = store.ExperienceManual
		}
		writeJSON(w, 201, s.Experience.Add(req))
	default:
		writeJSON(w, 405, map[string]string{"error": "use GET ou POST"})
	}
}

func (s *Server) handleExperienceUpdate(w http.ResponseWriter, r *http.Request) {
	if s.Experience == nil {
		writeJSON(w, 503, map[string]string{"error": "base de experiência indisponível"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req store.Experience
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ID) == "" {
		writeJSON(w, 400, map[string]string{"error": "informe id"})
		return
	}
	if e, ok := s.Experience.Update(req.ID, req); ok {
		writeJSON(w, 200, e)
		return
	}
	writeJSON(w, 404, map[string]string{"error": "entrada não encontrada"})
}

func (s *Server) handleExperienceToggle(w http.ResponseWriter, r *http.Request) {
	if s.Experience == nil {
		writeJSON(w, 503, map[string]string{"error": "base de experiência indisponível"})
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
	if s.Experience.SetEnabled(req.ID, req.Enabled) {
		writeJSON(w, 200, map[string]any{"status": "ok", "enabled": req.Enabled})
		return
	}
	writeJSON(w, 404, map[string]string{"error": "entrada não encontrada"})
}

func (s *Server) handleExperienceDelete(w http.ResponseWriter, r *http.Request) {
	id := s.idBody(w, r)
	if id == "" {
		return
	}
	if s.Experience != nil && s.Experience.Delete(id) {
		writeJSON(w, 200, map[string]string{"status": "removida"})
		return
	}
	writeJSON(w, 404, map[string]string{"error": "entrada não encontrada"})
}

func (s *Server) handleExperiencePurge(w http.ResponseWriter, r *http.Request) {
	if s.Experience == nil {
		writeJSON(w, 503, map[string]string{"error": "base de experiência indisponível"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req struct {
		Source string `json:"source"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Source) == "" {
		writeJSON(w, 400, map[string]string{"error": "informe source (ex.: learned, manual)"})
		return
	}
	n := s.Experience.DeleteBySource(req.Source)
	writeJSON(w, 200, map[string]any{"status": "ok", "removidas": n, "source": req.Source})
}
