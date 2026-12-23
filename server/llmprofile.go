package server

import (
	"cangaceiro/llm"
	"cangaceiro/store"
)

// ClientFromProfile monta o cliente de LLM de um perfil cadastrado (aba LLM).
// Único jeito de transformar cadastro em cliente, para modelo, chave, teto e
// esforço nunca divergirem entre os caminhos.
func ClientFromProfile(p store.LLMProfile) *llm.Client {
	c := llm.New(p.BaseURL, p.APIKey, p.Model)
	if p.MaxTokens > 0 {
		c.MaxTokens = p.MaxTokens
	}
	c.Effort = p.Effort
	c.ContextK = p.ContextK
	c.Name = p.Name
	return c
}

// chatClient é o LLM das análises fora de missão: sempre o perfil cadastrado
// (o ativo, ou o primeiro). O Client montado das flags/.env só vale quando não
// existe perfil nenhum. Resolvido a cada chamada: trocar o perfil ativo na UI
// vale na hora, sem reiniciar.
func (s *Server) chatClient() *llm.Client {
	if s.Profiles != nil {
		if p, ok := s.Profiles.Primary(); ok {
			return ClientFromProfile(p)
		}
	}
	return s.Client
}
