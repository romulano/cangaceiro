package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"cangaceiro/ingest"
	"cangaceiro/store"
)

// IngestScan lê a saída ESTRUTURADA de um scanner (nmap XML, nuclei JSONL ou
// NDJSON do arsenal) e a ingere direto no grafo de ativos/fatos — sem o LLM
// reparsear texto. WorkDir limita a leitura de arquivos ao diretório de trabalho.
type IngestScan struct {
	Store   *store.Store
	WorkDir string
}

func (t *IngestScan) Name() string { return "ingest_scan" }
func (t *IngestScan) Description() string {
	return "Ingere a saída ESTRUTURADA de um scanner direto no grafo (ativos + fatos), sem você reparsear " +
		"texto. Aceita nmap XML (-oX), nuclei JSONL (-jsonl) e o NDJSON (-json) do arsenal. Passe 'path' (arquivo " +
		"no diretório de trabalho) OU 'content' (o conteúdo). O formato é detectado sozinho. Mais barato e " +
		"confiável que ler a saída e chamar add_asset/record_fact à mão."
}
func (t *IngestScan) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{
"path":{"type":"string","description":"Arquivo com a saída do scanner (relativo ao diretório de trabalho)."},
"content":{"type":"string","description":"Alternativa a path: o conteúdo da saída do scanner."},
"source":{"type":"string","description":"Rótulo de origem para os fatos (ex.: 'nmap top-1000', 'nuclei cves'). Opcional."}
}}`)
}

func (t *IngestScan) Run(ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Path    string `json:"path"`
		Content string `json:"content"`
		Source  string `json:"source"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", err
	}
	var data []byte
	src := strings.TrimSpace(a.Source)
	if strings.TrimSpace(a.Content) != "" {
		data = []byte(a.Content)
		if src == "" {
			src = "conteúdo inline"
		}
	} else if strings.TrimSpace(a.Path) != "" {
		p := a.Path
		if !filepath.IsAbs(p) && t.WorkDir != "" {
			p = filepath.Join(t.WorkDir, p)
		}
		// confina ao diretório de trabalho
		if t.WorkDir != "" {
			abs, err := filepath.Abs(p)
			if err != nil {
				return "", err
			}
			wd, _ := filepath.Abs(t.WorkDir)
			rel, err := filepath.Rel(wd, abs)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return "", fmt.Errorf("caminho fora do diretório de trabalho: %s", a.Path)
			}
			p = abs
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return "", fmt.Errorf("não li %s: %w", a.Path, err)
		}
		data = b
		if src == "" {
			src = filepath.Base(a.Path)
		}
	} else {
		return "", fmt.Errorf("passe 'path' (arquivo) ou 'content' (conteúdo da saída do scanner)")
	}

	res, err := ingest.Auto(data, src)
	if err != nil {
		return "", err
	}

	newAssets, updAssets := 0, 0
	for _, as := range res.Assets {
		if as.Value == "" {
			continue
		}
		_, created := t.Store.AddAsset(as)
		if created {
			newAssets++
		} else {
			updAssets++
		}
	}
	factIDs := 0
	hyp := store.HypFrom(ctx)
	for _, f := range res.Facts {
		if strings.TrimSpace(f.Summary) == "" {
			continue
		}
		f.Hyp = hyp
		t.Store.SaveFact(f)
		factIDs++
	}

	return fmt.Sprintf("ingerido (%s via %s): %d ativo(s) novo(s), %d atualizado(s), %d fato(s). Veja list_assets.",
		res.Format, src, newAssets, updAssets, factIDs), nil
}
