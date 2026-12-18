package server

import (
	"encoding/json"
	"net/http"
	"strings"

	"cangaceiro/store"
)

func (s *Server) handleKnowledge(w http.ResponseWriter, r *http.Request) {
	if s.Knowledge == nil {
		writeJSON(w, 503, map[string]string{"error": "base de conhecimento indisponível"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, 200, map[string]any{
			"knowledge": s.Knowledge.List(),
			"count":     s.Knowledge.Count(),
			"enabled":   s.Knowledge.CountEnabled(),
		})
	case http.MethodPost:
		var req store.Knowledge
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "corpo inválido"})
			return
		}
		if strings.TrimSpace(req.Title) == "" && strings.TrimSpace(req.Technique) == "" {
			writeJSON(w, 400, map[string]string{"error": "informe ao menos título ou técnica"})
			return
		}
		if strings.TrimSpace(req.Source) == "" {
			req.Source = store.KnowledgeManual
		}
		writeJSON(w, 201, s.Knowledge.Add(req))
	default:
		writeJSON(w, 405, map[string]string{"error": "use GET ou POST"})
	}
}

func (s *Server) handleKnowledgeUpdate(w http.ResponseWriter, r *http.Request) {
	if s.Knowledge == nil {
		writeJSON(w, 503, map[string]string{"error": "base de conhecimento indisponível"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req store.Knowledge
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ID) == "" {
		writeJSON(w, 400, map[string]string{"error": "informe id"})
		return
	}
	if k, ok := s.Knowledge.Update(req.ID, req); ok {
		writeJSON(w, 200, k)
		return
	}
	writeJSON(w, 404, map[string]string{"error": "entrada não encontrada"})
}

func (s *Server) handleKnowledgeToggle(w http.ResponseWriter, r *http.Request) {
	if s.Knowledge == nil {
		writeJSON(w, 503, map[string]string{"error": "base de conhecimento indisponível"})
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
	if s.Knowledge.SetEnabled(req.ID, req.Enabled) {
		writeJSON(w, 200, map[string]any{"status": "ok", "enabled": req.Enabled})
		return
	}
	writeJSON(w, 404, map[string]string{"error": "entrada não encontrada"})
}

func (s *Server) handleKnowledgeDelete(w http.ResponseWriter, r *http.Request) {
	id := s.idBody(w, r)
	if id == "" {
		return
	}
	if s.Knowledge != nil && s.Knowledge.Delete(id) {
		writeJSON(w, 200, map[string]string{"status": "removida"})
		return
	}
	writeJSON(w, 404, map[string]string{"error": "entrada não encontrada"})
}

func (s *Server) handleKnowledgePurge(w http.ResponseWriter, r *http.Request) {
	if s.Knowledge == nil {
		writeJSON(w, 503, map[string]string{"error": "base de conhecimento indisponível"})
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
		writeJSON(w, 400, map[string]string{"error": "informe source (ex.: hackerone, manual, cve)"})
		return
	}
	n := s.Knowledge.DeleteBySource(req.Source)
	writeJSON(w, 200, map[string]any{"status": "ok", "removidas": n, "source": req.Source})
}
