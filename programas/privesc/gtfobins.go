package main

import (
	_ "embed"
	"encoding/json"
	"path/filepath"
	"strings"
)

//go:embed gtfobins.json
var gtfobinsRaw []byte

type Tecnica struct {
	Fn   string `json:"fn"`
	Code string `json:"code"`
	Nota string `json:"nota,omitempty"`
}

type BinTecnicas struct {
	Sudo []Tecnica `json:"sudo,omitempty"`
	Suid []Tecnica `json:"suid,omitempty"`
	Caps []Tecnica `json:"caps,omitempty"`
}

type GTFO struct {
	Fonte    string                 `json:"fonte"`
	GeradoEm string                 `json:"gerado_em"`
	Bins     map[string]BinTecnicas `json:"bins"`
}

func carregarGTFO() (*GTFO, error) {
	var g GTFO
	if err := json.Unmarshal(gtfobinsRaw, &g); err != nil {
		return nil, err
	}
	return &g, nil
}

func (g *GTFO) tecnicasSudo(caminho string) []Tecnica {
	if b := g.buscar(caminho); b != nil {
		return b.Sudo
	}
	return nil
}

func (g *GTFO) tecnicasSuid(caminho string) []Tecnica {
	if b := g.buscar(caminho); b != nil {
		return b.Suid
	}
	return nil
}

func (g *GTFO) tecnicasCaps(caminho string) []Tecnica {
	if b := g.buscar(caminho); b != nil {
		return b.Caps
	}
	return nil
}

func (g *GTFO) buscar(caminho string) *BinTecnicas {
	for _, nome := range candidatos(caminho) {
		if b, ok := g.Bins[nome]; ok {
			return &b
		}
	}
	return nil
}

func candidatos(caminho string) []string {
	base := filepath.Base(strings.TrimSpace(caminho))
	if base == "" || base == "." || base == "/" {
		return nil
	}
	out := []string{base}
	if i := strings.LastIndexByte(base, '.'); i > 0 && soDigitos(base[i+1:]) {
		out = append(out, base[:i])
	}
	semDig := strings.TrimRight(out[len(out)-1], "0123456789")
	if semDig != "" && semDig != out[len(out)-1] {
		out = append(out, semDig)
	}
	return out
}

func soDigitos(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
