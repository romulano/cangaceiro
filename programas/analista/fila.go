package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
)

type PedidoFila struct {
	Origem     string   `json:"origem"`
	Ferramenta string   `json:"ferramenta,omitempty"`
	Args       []string `json:"args,omitempty"`
	Alvo       string   `json:"alvo,omitempty"`
	Porque     string   `json:"porque"`
	Espera     string   `json:"espera,omitempty"`
	TTL        string   `json:"ttl,omitempty"`
	Fase       string   `json:"fase,omitempty"`
	Orcamento  string   `json:"orcamento,omitempty"`

	Vetar *Veto `json:"vetar,omitempty"`

	Wordlist       *Wordlist      `json:"wordlist,omitempty"`
	TrocarWordlist *TrocaWordlist `json:"trocar_wordlist,omitempty"`
}

func lerDesde(caminho string, offset int64, restos []byte) ([]Evento, int64, []byte, error) {
	f, err := os.Open(caminho)
	if err != nil {
		return nil, offset, restos, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, offset, restos, err
	}
	if st.Size() < offset {
		offset, restos = 0, nil
	}
	if st.Size() == offset {
		return nil, offset, restos, nil
	}
	if _, err := f.Seek(offset, 0); err != nil {
		return nil, offset, restos, err
	}
	buf := make([]byte, st.Size()-offset)
	n, err := f.Read(buf)
	if n <= 0 {
		return nil, offset, restos, err
	}
	dados := append(restos, buf[:n]...)
	novoOffset := offset + int64(n)

	var evs []Evento
	for {
		i := bytes.IndexByte(dados, '\n')
		if i < 0 {
			break
		}
		linha := bytes.TrimSpace(dados[:i])
		dados = dados[i+1:]
		if len(linha) == 0 || linha[0] != '{' {
			continue
		}
		var ev Evento
		if json.Unmarshal(linha, &ev) == nil {
			evs = append(evs, ev)
		}
	}
	return evs, novoOffset, dados, nil
}

func appendFila(caminho string, p PedidoFila) error {
	if err := os.MkdirAll(filepath.Dir(caminho), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(caminho, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	return err
}
