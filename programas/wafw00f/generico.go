package main

import "fmt"

const (
	motivoConexao   = "O bloqueio está sendo feito no nível de conexão/pacote."
	motivoServer    = "O cabeçalho Server muda quando um ataque é detectado."
	motivoStatus    = "O servidor devolve um código de resposta diferente quando um ataque é usado."
	motivoFechou    = "Ele fechou a conexão para um pedido normal."
	motivoSemAgente = "A resposta foi diferente quando o pedido não veio de um navegador."
)

func (s *Sonda) Generico() (bool, string) {
	normal := s.Normal
	if normal == nil {
		return true, motivoConexao
	}

	if semUA := s.SemUserAgent(); semUA != nil && semUA.Status != normal.Status {
		return true, fmt.Sprintf("%s\nO código normal é %d, e sem o cabeçalho User-Agent é %d.",
			motivoSemAgente, normal.Status, semUA.Status)
	}

	for _, t := range []struct {
		nome  string
		fazer func() *Resposta
	}{
		{"cross-site scripting", s.AtaqueXSS},
		{"travessia de diretório", s.AtaqueLFI},
		{"injeção de SQL", s.AtaqueSQLi},
	} {
		r := t.fazer()
		if r == nil {
			return true, motivoConexao
		}
		if r.Status != normal.Status {
			return true, fmt.Sprintf("%s\nO código normal é %d, e para %s é %d.",
				motivoStatus, normal.Status, t.nome, r.Status)
		}
	}

	if s.Ataque != nil {
		norm := normal.Header.Get("Server")
		atq := s.Ataque.Header.Get("Server")
		if norm != atq {
			return true, fmt.Sprintf("%s\nNo pedido normal o Server é %q, e na resposta ao ataque é %q.",
				motivoServer, norm, atq)
		}
	}
	return false, ""
}
