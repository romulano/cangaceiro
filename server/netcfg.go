package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"cangaceiro/netctl"
	"cangaceiro/store"
	"cangaceiro/tool"
)

func (s *Server) hasActiveProxy() bool {
	if s.Proxies == nil {
		return false
	}
	_, ok := s.Proxies.Active()
	return ok
}
func (s *Server) hasActiveVPN() bool {
	if s.Vpns == nil {
		return false
	}
	_, ok := s.Vpns.Active()
	return ok
}

func proxyPublic(p store.ProxyConfig) map[string]any {
	return map[string]any{
		"id": p.ID, "name": p.Name, "url": store.RedactProxyURL(p.URL),
		"http_fallback": p.HTTPFallback, "active": p.Active,
		"created": p.Created, "last_status": p.LastStatus, "last_test": p.LastTest,
	}
}

func (s *Server) handleProxies(w http.ResponseWriter, r *http.Request) {
	if s.Proxies == nil {
		writeJSON(w, 503, map[string]string{"error": "proxies indisponíveis"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		list := s.Proxies.List()
		out := make([]map[string]any, 0, len(list))
		for _, p := range list {
			out = append(out, proxyPublic(p))
		}
		writeJSON(w, 200, map[string]any{"proxies": out})
	case http.MethodPost:
		var req store.ProxyConfig
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.URL) == "" {
			writeJSON(w, 400, map[string]string{"error": "informe a URL (ex.: socks5://user:senha@host:porta)"})
			return
		}
		writeJSON(w, 201, proxyPublic(s.Proxies.Add(req)))
	default:
		writeJSON(w, 405, map[string]string{"error": "use GET ou POST"})
	}
}

func (s *Server) handleProxyUpdate(w http.ResponseWriter, r *http.Request) {
	if s.Proxies == nil {
		writeJSON(w, 503, map[string]string{"error": "proxies indisponíveis"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req store.ProxyConfig
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ID) == "" {
		writeJSON(w, 400, map[string]string{"error": "informe id"})
		return
	}
	if p, ok := s.Proxies.Update(req.ID, req); ok {
		writeJSON(w, 200, proxyPublic(p))
		return
	}
	writeJSON(w, 404, map[string]string{"error": "proxy não encontrado"})
}

func (s *Server) handleProxyActivate(w http.ResponseWriter, r *http.Request) {
	id := s.idBody(w, r)
	if id == "" {
		return
	}
	if s.Proxies != nil && s.Proxies.SetActive(id) {
		writeJSON(w, 200, map[string]string{"status": "ativado"})
		return
	}
	writeJSON(w, 404, map[string]string{"error": "proxy não encontrado"})
}

func (s *Server) handleProxyDelete(w http.ResponseWriter, r *http.Request) {
	id := s.idBody(w, r)
	if id == "" {
		return
	}
	if s.Proxies != nil && s.Proxies.Delete(id) {
		writeJSON(w, 200, map[string]string{"status": "removido"})
		return
	}
	writeJSON(w, 404, map[string]string{"error": "proxy não encontrado"})
}

func (s *Server) handleProxyTest(w http.ResponseWriter, r *http.Request) {
	id := s.idBody(w, r)
	if id == "" {
		return
	}
	if s.Proxies == nil {
		writeJSON(w, 503, map[string]string{"error": "proxies indisponíveis"})
		return
	}
	p, ok := s.Proxies.Get(id)
	if !ok {
		writeJSON(w, 404, map[string]string{"error": "proxy não encontrado"})
		return
	}
	start := time.Now()
	u, err := netctl.ResolveProxy(p, nil)
	ms := time.Since(start).Milliseconds()
	if err != nil {
		s.Proxies.SetTest(id, trunc("erro: "+err.Error(), 180))
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error(), "ms": ms})
		return
	}
	s.Proxies.SetTest(id, fmt.Sprintf("ok · %s · %dms", u.Scheme, ms))
	writeJSON(w, 200, map[string]any{"ok": true, "ms": ms, "scheme": u.Scheme})
}

func (s *Server) handleVPNs(w http.ResponseWriter, r *http.Request) {
	if s.Vpns == nil {
		writeJSON(w, 503, map[string]string{"error": "VPNs indisponíveis"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, 200, map[string]any{"vpns": s.Vpns.List()})
	case http.MethodPost:
		var req store.VPNConfig
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Dir) == "" {
			writeJSON(w, 400, map[string]string{"error": "informe o diretório (dir) onde está o vpn.sh"})
			return
		}
		writeJSON(w, 201, s.Vpns.Add(req))
	default:
		writeJSON(w, 405, map[string]string{"error": "use GET ou POST"})
	}
}

func (s *Server) handleVPNUpdate(w http.ResponseWriter, r *http.Request) {
	if s.Vpns == nil {
		writeJSON(w, 503, map[string]string{"error": "VPNs indisponíveis"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "use POST"})
		return
	}
	var req store.VPNConfig
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ID) == "" {
		writeJSON(w, 400, map[string]string{"error": "informe id"})
		return
	}
	if v, ok := s.Vpns.Update(req.ID, req); ok {
		writeJSON(w, 200, v)
		return
	}
	writeJSON(w, 404, map[string]string{"error": "VPN não encontrada"})
}

func (s *Server) handleVPNActivate(w http.ResponseWriter, r *http.Request) {
	id := s.idBody(w, r)
	if id == "" {
		return
	}
	if s.Vpns != nil && s.Vpns.SetActive(id) {
		writeJSON(w, 200, map[string]string{"status": "ativada"})
		return
	}
	writeJSON(w, 404, map[string]string{"error": "VPN não encontrada"})
}

func (s *Server) handleVPNDelete(w http.ResponseWriter, r *http.Request) {
	id := s.idBody(w, r)
	if id == "" {
		return
	}
	if s.Vpns != nil && s.Vpns.Delete(id) {
		writeJSON(w, 200, map[string]string{"status": "removida"})
		return
	}
	writeJSON(w, 404, map[string]string{"error": "VPN não encontrada"})
}

func (s *Server) handleVPNTest(w http.ResponseWriter, r *http.Request) {
	id := s.idBody(w, r)
	if id == "" {
		return
	}
	if s.Vpns == nil {
		writeJSON(w, 503, map[string]string{"error": "VPNs indisponíveis"})
		return
	}
	v, ok := s.Vpns.Get(id)
	if !ok {
		writeJSON(w, 404, map[string]string{"error": "VPN não encontrada"})
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	out, err := netctl.VPNStatus(ctx, v)
	status := "ok"
	if err != nil {
		status = "erro: " + err.Error()
	}
	s.Vpns.SetTest(id, trunc(status, 180))
	writeJSON(w, 200, map[string]any{"ok": err == nil, "output": trunc(strings.TrimSpace(out), 4000), "error": errStr(err)})
}

func (s *Server) handlePrograms(w http.ResponseWriter, r *http.Request) {
	dir := s.ProgsDir
	if dir == "" {
		writeJSON(w, 200, map[string]any{"programs": []any{}, "dir": ""})
		return
	}
	list := tool.ListArsenal(dir)
	if list == nil {
		list = []tool.ProgramInfo{}
	}
	writeJSON(w, 200, map[string]any{"programs": list, "dir": dir})
}

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
