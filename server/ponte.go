package server

import (
	"encoding/json"
	"net/http"

	"cangaceiro/ponte"
)

func (s *Server) ponteReady(w http.ResponseWriter) bool {
	if s.Ponte == nil {
		writeJSON(w, 503, map[string]string{"error": "leitura de missões indisponível"})
		return false
	}
	return true
}

// GET /api/ponte → endereços de escuta e serviços autorizados.
// POST /api/ponte {nome} → autoriza um serviço; o token só aparece nesta resposta.
func (s *Server) handlePonte(w http.ResponseWriter, r *http.Request) {
	if !s.ponteReady(w) {
		return
	}
	if r.Method == http.MethodPost {
		var req struct {
			Nome string `json:"nome"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "informe nome"})
			return
		}
		sv, token, err := s.Ponte.Servicos.Criar(req.Nome)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, 200, map[string]any{"servico": sv, "token": token})
		return
	}
	l, err := s.Ponte.Servicos.Listar()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"contrato": ponte.VersaoContrato, "escutas": s.Ponte.Escutas(), "servicos": l})
}

func (s *Server) handlePonteRevogar(w http.ResponseWriter, r *http.Request) {
	if !s.ponteReady(w) {
		return
	}
	id := s.idBody(w, r)
	if id == "" {
		return
	}
	ok, err := s.Ponte.Servicos.Revogar(id)
	switch {
	case err != nil:
		writeJSON(w, 500, map[string]string{"error": err.Error()})
	case !ok:
		writeJSON(w, 404, map[string]string{"error": "serviço não encontrado"})
	default:
		writeJSON(w, 200, map[string]string{"status": "revogado"})
	}
}

// GET /api/ponte/missoes → as missões que um serviço consegue ler.
func (s *Server) handlePonteMissoes(w http.ResponseWriter, r *http.Request) {
	if s.ponteReady(w) {
		writeJSON(w, 200, map[string]any{"missoes": s.Ponte.Fonte.Listar()})
	}
}

// GET /api/ponte/previa?id= → exatamente o que o serviço recebe, já mascarado.
func (s *Server) handlePontePrevia(w http.ResponseWriter, r *http.Request) {
	if !s.ponteReady(w) {
		return
	}
	d, err := s.Ponte.Montar(r.Context(), r.URL.Query().Get("id"))
	if err != nil {
		st, _ := ponte.Codigo(err)
		writeJSON(w, st, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, d)
}
