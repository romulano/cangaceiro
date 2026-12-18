package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type coluna struct {
	nome string
	tipo string
}

func (c coluna) binaria() bool {
	t := strings.ToLower(c.tipo)
	for _, b := range []string{"blob", "binary", "bytea", "image", "raw"} {
		if strings.Contains(t, b) {
			return true
		}
	}
	return false
}

func (r *runner) enumDBs(ctx context.Context) ([]string, error) {
	if !r.d.MultiDB {
		return []string{"main"}, nil
	}
	return r.lista(ctx, r.d.ListaDBs, 0)
}

func (r *runner) enumTabelas(ctx context.Context, db string) ([]string, error) {
	sql := r.d.ListaTabs(db)
	aviso("[*] enumerando por: %s\n", sql)
	return r.lista(ctx, sql, 0)
}

func (r *runner) enumColunas(ctx context.Context, db, tab string) ([]coluna, error) {
	brutas, err := r.lista(ctx, r.d.ListaCols(db, tab), 0)
	if err != nil {
		return nil, err
	}
	var out []coluna
	for _, b := range brutas {
		b = strings.TrimSuffix(b, "  [NÃO VERIFICADO]")
		nome, tipo, _ := strings.Cut(b, "|")
		if nome == "" {
			continue
		}
		out = append(out, coluna{nome: nome, tipo: tipo})
	}
	return out, nil
}

type tabelaDump struct {
	db      string
	tab     string
	cols    []coluna
	linhas  [][]string
	total   int
	parcial bool
}

func (r *runner) dumpTabela(ctx context.Context, db, tab string, filtro []string) (*tabelaDump, error) {
	cols, err := r.enumColunas(ctx, db, tab)
	if err != nil {
		return nil, err
	}
	if len(cols) == 0 {
		return nil, fmt.Errorf("nenhuma coluna em %s", tab)
	}
	if len(filtro) > 0 {
		var sel []coluna
		for _, c := range cols {
			for _, f := range filtro {
				if strings.EqualFold(c.nome, f) {
					sel = append(sel, c)
				}
			}
		}
		if len(sel) == 0 {
			return nil, fmt.Errorf("nenhuma das colunas pedidas existe em %s", tab)
		}
		cols = sel
	}

	alvo := r.d.Qualifica(db, tab)
	total, err := r.inteiro(ctx, fmt.Sprintf("SELECT COUNT(*) FROM %s", alvo), 100000)
	if err != nil {
		return nil, err
	}

	td := &tabelaDump{db: db, tab: tab, cols: cols, total: total}
	if total == 0 {
		return td, nil
	}

	n := total
	if r.cfg.maxRows > 0 && n > r.cfg.maxRows {
		n = r.cfg.maxRows
		td.parcial = true
		aviso("[!] %s: %d linha(s), extraindo %d (-max-rows %d; 0 remove o teto)\n",
			tab, total, n, r.cfg.maxRows)
	}

	expr := r.concatLinha(cols)
	base := fmt.Sprintf("SELECT %s FROM %s", expr, alvo)
	if !r.cfg.semOrdem {
		base += " ORDER BY 1"
	}

	linhas, err := r.lista(ctx, base, n)
	if err != nil {
		return td, err
	}
	for _, l := range linhas {
		l = strings.TrimSuffix(l, "  [NÃO VERIFICADO]")
		p, ok := partesLinha(l, len(cols))
		if !ok {
			p = append(p, "")
			p = p[:len(cols)]
			p[len(cols)-1] = "[COLUNAS AMBÍGUAS: " + l + "]"
		}
		td.linhas = append(td.linhas, p)
	}
	return td, nil
}

func (td *tabelaDump) texto() string {
	var b strings.Builder
	fmt.Fprintf(&b, "-- sqlidump\n-- tabela:   %s\n-- colunas:  %d\n-- linhas:   %d extraída(s) de %d\n--\n",
		td.tab, len(td.cols), len(td.linhas), td.total)
	for _, c := range td.cols {
		fmt.Fprintf(&b, "-- %-28s %s\n", c.nome, c.tipo)
	}
	b.WriteString("\n")

	nomes := make([]string, len(td.cols))
	for i, c := range td.cols {
		nomes[i] = "`" + c.nome + "`"
	}
	for _, l := range td.linhas {
		vals := make([]string, len(l))
		for i, v := range l {
			if v == marcaNulo {
				vals[i] = "NULL"
				continue
			}
			vals[i] = "'" + strings.ReplaceAll(v, "'", "''") + "'"
		}
		fmt.Fprintf(&b, "INSERT INTO `%s` (%s) VALUES (%s);\n",
			td.tab, strings.Join(nomes, ","), strings.Join(vals, ","))
	}
	return b.String()
}

func (td *tabelaDump) jsonTexto() string {
	var b strings.Builder
	b.WriteString("[\n")
	for i, l := range td.linhas {
		if i > 0 {
			b.WriteString(",\n")
		}
		b.WriteString("{")
		for j, c := range td.cols {
			if j > 0 {
				b.WriteString(",")
			}
			k, _ := json.Marshal(c.nome)
			b.Write(k)
			b.WriteString(":")
			switch {
			case j >= len(l):
				b.WriteString("null")
			case l[j] == marcaNulo:
				b.WriteString("null")
			default:
				v, _ := json.Marshal(l[j])
				b.Write(v)
			}
		}
		b.WriteString("}")
	}
	b.WriteString("\n]\n")
	return b.String()
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

func (td *tabelaDump) tabelaHumana() string {
	larg := make([]int, len(td.cols))
	for i, c := range td.cols {
		larg[i] = len(c.nome)
	}
	for _, l := range td.linhas {
		for i, v := range l {
			if i < len(larg) && len(v) > larg[i] {
				larg[i] = len(v)
			}
		}
	}
	for i := range larg {
		if larg[i] > 60 {
			larg[i] = 60
		}
	}

	corta := func(s string, n int) string {
		if len(s) > n {
			return s[:n-1] + "…"
		}
		return s + strings.Repeat(" ", n-len(s))
	}

	var b strings.Builder
	var cab, sep []string
	for i, c := range td.cols {
		cab = append(cab, corta(c.nome, larg[i]))
		sep = append(sep, strings.Repeat("-", larg[i]))
	}
	fmt.Fprintf(&b, "| %s |\n| %s |\n", strings.Join(cab, " | "), strings.Join(sep, " | "))
	for _, l := range td.linhas {
		var celulas []string
		for i, v := range l {
			if i < len(larg) {
				celulas = append(celulas, corta(v, larg[i]))
			}
		}
		fmt.Fprintf(&b, "| %s |\n", strings.Join(celulas, " | "))
	}
	return b.String()
}

func grava(caminho, conteudo string) (int, error) {
	if dir := filepath.Dir(caminho); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return 0, err
		}
	}
	if err := os.WriteFile(caminho, []byte(conteudo), 0o644); err != nil {
		return 0, err
	}
	return len(conteudo), nil
}
