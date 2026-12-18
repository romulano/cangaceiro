package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func curlComChave(o *opcoes, caminho string, extra ...string) string {
	partes := []string{"curl", "-s"}
	partes = append(partes, extra...)
	if o.key != "" {
		partes = append(partes,
			`-H "apikey: `+o.key+`"`,
			`-H "Authorization: Bearer `+o.key+`"`)
	}
	if o.bearer != "" && o.bearer != o.key {
		partes = append(partes, `-H "Authorization: Bearer `+o.bearer+`"`)
	}
	partes = append(partes, `'`+o.url+caminho+`'`)
	return strings.Join(partes, " ")
}

type ItemColetado struct {
	Tabela  string `json:"tabela"`
	Linhas  int    `json:"linhas"`
	Bytes   int    `json:"bytes"`
	Arquivo string `json:"arquivo"`
	URL     string `json:"url"`
	Comando string `json:"comando"`
	Quando  string `json:"quando"`
}

var coletados []ItemColetado

func nomeSeguro(s string) string {
	s = strings.TrimSpace(s)
	limpo := make([]rune, 0, len(s))
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-', r == '.':
			limpo = append(limpo, r)
		default:
			limpo = append(limpo, '_')
		}
	}
	out := strings.Trim(string(limpo), "._")
	if out == "" {
		return "relacao"
	}
	if len(out) > 80 {
		out = out[:80]
	}
	return out
}

func salvarColeta(o *opcoes, tabela, corpo string, linhas int) string {
	if o.out == "" {
		return ""
	}
	if err := os.MkdirAll(o.out, 0o755); err != nil {
		emitLog("warn", "não consegui criar "+o.out+": "+err.Error())
		return ""
	}
	arq := filepath.Join(o.out, nomeSeguro(tabela)+".json")
	if err := os.WriteFile(arq, []byte(corpo), 0o600); err != nil {
		emitLog("warn", "não consegui gravar "+arq+": "+err.Error())
		return ""
	}
	coletados = append(coletados, ItemColetado{
		Tabela: tabela, Linhas: linhas, Bytes: len(corpo), Arquivo: arq,
		URL:     o.url + "/rest/v1/" + tabela,
		Comando: curlComChave(o, "/rest/v1/"+tabela+"?select=*"),
		Quando:  time.Now().Format(time.RFC3339),
	})
	return arq
}

func gravarIndice(o *opcoes) {
	if o.out == "" || len(coletados) == 0 {
		return
	}
	sort.Slice(coletados, func(i, j int) bool { return coletados[i].Tabela < coletados[j].Tabela })
	arq := filepath.Join(o.out, "indice.json")
	b, err := json.MarshalIndent(map[string]any{
		"instancia": o.url,
		"chave":     o.key,
		"gerado_em": time.Now().Format(time.RFC3339),
		"relacoes":  coletados,
	}, "", "  ")
	if err != nil {
		return
	}
	if err := os.WriteFile(arq, b, 0o600); err != nil {
		emitLog("warn", "não consegui gravar o índice: "+err.Error())
		return
	}
	emit("loot", ev{"path": arq, "key": "indice-da-coleta", "bytes": len(b)})
	info("dados coletados: %d relação(ões) em %s (índice: %s)", len(coletados), o.out, arq)
	if !jsonOut {
		fmt.Printf("\n[i] reveja depois, sem tocar no alvo:  supaprobe -ver %s\n", o.out)
	}
}

func verColeta(dir string, tabelas []string) error {
	arq := filepath.Join(dir, "indice.json")
	b, err := os.ReadFile(arq)
	if err != nil {
		return fmt.Errorf("não achei o índice em %s: %v (o diretório é o mesmo que você passou em -out?)", arq, err)
	}
	var idx struct {
		Instancia string         `json:"instancia"`
		Chave     string         `json:"chave"`
		GeradoEm  string         `json:"gerado_em"`
		Relacoes  []ItemColetado `json:"relacoes"`
	}
	if err := json.Unmarshal(b, &idx); err != nil {
		return fmt.Errorf("índice ilegível em %s: %v", arq, err)
	}

	fmt.Printf("instância: %s\ncoletado em: %s\n", idx.Instancia, idx.GeradoEm)
	if idx.Chave != "" {
		fmt.Printf("chave:     %s\n", idx.Chave)
	}
	fmt.Printf("\n%-28s %10s %10s  %s\n", "RELAÇÃO", "LINHAS", "BYTES", "ARQUIVO")
	for _, it := range idx.Relacoes {
		fmt.Printf("%-28s %10d %10d  %s\n", it.Tabela, it.Linhas, it.Bytes, it.Arquivo)
	}

	quer := map[string]bool{}
	for _, t := range tabelas {
		if t = strings.TrimSpace(t); t != "" {
			quer[strings.ToLower(t)] = true
		}
	}
	if len(quer) == 0 {
		fmt.Printf("\n[i] conteúdo de uma relação:  supaprobe -ver %s -tabelas <nome>\n", dir)
		return nil
	}
	for _, it := range idx.Relacoes {
		if !quer[strings.ToLower(it.Tabela)] {
			continue
		}
		corpo, err := os.ReadFile(it.Arquivo)
		if err != nil {
			fmt.Printf("\n--- %s: não consegui ler %s (%v)\n", it.Tabela, it.Arquivo, err)
			continue
		}
		fmt.Printf("\n--- %s (%s) ---\n%s\n", it.Tabela, it.Arquivo, strings.TrimRight(string(corpo), "\n"))
		fmt.Printf("comando que a reproduz: %s\n", it.Comando)
	}
	return nil
}
