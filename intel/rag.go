package intel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"

	"cangaceiro/store"
)

// IDExterno identifica o item na Gaiola. Sai da mesma chave da deduplicação, então o
// mesmo aviso coletado de novo cai no mesmo documento.
func IDExterno(it Item) string {
	h := sha256.Sum256([]byte(itemKey(it)))
	return store.RagIntel + ":" + hex.EncodeToString(h[:12])
}

// Categoria separa explorados ativamente (KEV), exploits e avisos.
func Categoria(it Item) string {
	for _, t := range it.Tags {
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "kev":
			return store.RagIntelKEV
		case "exploit":
			return store.RagIntelExploit
		}
	}
	return store.RagIntelAviso
}

// UseRag passa a guardar e buscar os itens na Gaiola. Chamar antes de usar o store.
func (s *Store) UseRag(r store.Rag) { s.rag = r }

// Carregar troca os itens em memória pelos que vieram da Gaiola.
func (s *Store) Carregar(itens []Item) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items, s.itemSeen = itens, map[string]bool{}
	for _, it := range itens {
		s.itemSeen[itemKey(it)] = true
	}
}

// ArquivarLocal move o arquivo de itens para a pasta de backup.
func (s *Store) ArquivarLocal(dir string) error {
	err := os.Rename(filepath.Join(s.dir, "intel_items.jsonl"), filepath.Join(dir, "intel_items.jsonl"))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// Buscar procura na Gaiola; sem ela, no que está em memória (Search). Consulta com
// CVE-ID vai só pela busca exata: por significado, um CVE se parece com qualquer outro.
func (s *Store) Buscar(ctx context.Context, query string, limit int) []Item {
	if s.rag == nil || strings.TrimSpace(query) == "" {
		return s.Search(query, limit)
	}
	c := store.RagConsulta{Texto: query, Limite: limit,
		Categorias: []string{store.RagIntelKEV, store.RagIntelExploit, store.RagIntelAviso}}
	if cves := ExtractCVEs(query); len(cves) > 0 {
		c.Texto, c.SoTextual = strings.Join(cves, " "), true
	}
	ids, err := s.rag.Buscar(ctx, c)
	if err != nil {
		return s.Search(query, limit)
	}
	quero := make(map[string]int, len(ids))
	for i, id := range ids {
		quero[id] = i
	}
	achados := make([]*Item, len(ids))
	for _, it := range s.Items(0) {
		if i, ok := quero[IDExterno(it)]; ok {
			cp := it
			achados[i] = &cp
		}
	}
	out := make([]Item, 0, len(ids))
	for _, it := range achados {
		if it != nil {
			out = append(out, *it)
		}
	}
	return out
}
