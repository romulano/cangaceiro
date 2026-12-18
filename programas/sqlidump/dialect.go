package main

import (
	"fmt"
	"strings"
)

type Dialect struct {
	Nome string

	SondaV string
	SondaF string

	Erro string

	Length   func(expr string) string
	CharAt   func(expr string, pos int) string
	AsText   func(expr string) string
	Coalesce func(expr, alt string) string
	Hex      func(expr string) string
	Concat   func(partes ...string) string
	Limit    func(sql string, off int) string
	StrLit   func(s string) string
	Ident    func(s string) string

	Versao     string
	BancoAtual string
	Usuario    string

	MultiDB   bool
	ListaDBs  string
	ListaTabs func(db string) string
	ListaCols func(db, tab string) string
	Qualifica func(db, tab string) string
}

func lit(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

var dialSQLite = &Dialect{
	Nome:     "sqlite",
	SondaV:   "length(sqlite_version())>0",
	SondaF:   "length(sqlite_version())<0",
	Erro:     "abs(-9223372036854775808)",
	Length:   func(e string) string { return fmt.Sprintf("length((%s))", e) },
	CharAt:   func(e string, p int) string { return fmt.Sprintf("unicode(substr((%s),%d,1))", e, p) },
	AsText:   func(e string) string { return fmt.Sprintf("CAST((%s) AS TEXT)", e) },
	Coalesce: func(e, alt string) string { return fmt.Sprintf("coalesce(%s,%s)", e, alt) },
	Hex:      func(e string) string { return fmt.Sprintf("hex((%s))", e) },
	Concat: func(p ...string) string {
		return strings.Join(p, "||")
	},
	Limit:      func(sql string, off int) string { return fmt.Sprintf("%s LIMIT 1 OFFSET %d", sql, off) },
	StrLit:     lit,
	Ident:      func(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` },
	Versao:     "sqlite_version()",
	BancoAtual: "'main'",
	Usuario:    "'n/a (sqlite embutido)'",
	MultiDB:    false,
	ListaTabs: func(db string) string {
		return "SELECT name FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%'"
	},
	ListaCols: func(db, tab string) string {
		return fmt.Sprintf("SELECT name||'|'||type FROM pragma_table_info(%s)", lit(tab))
	},
	Qualifica: func(db, tab string) string {
		return `"` + strings.ReplaceAll(tab, `"`, `""`) + `"`
	},
}

var dialMySQL = &Dialect{
	Nome:     "mysql",
	SondaV:   "length(@@version)>0 AND length(concat(1))>0",
	SondaF:   "length(@@version)<0",
	Erro:     "exp(710)",
	Length:   func(e string) string { return fmt.Sprintf("length((%s))", e) },
	CharAt:   func(e string, p int) string { return fmt.Sprintf("ascii(substring((%s),%d,1))", e, p) },
	AsText:   func(e string) string { return fmt.Sprintf("CAST((%s) AS CHAR)", e) },
	Coalesce: func(e, alt string) string { return fmt.Sprintf("ifnull(%s,%s)", e, alt) },
	Hex:      func(e string) string { return fmt.Sprintf("hex((%s))", e) },
	Concat: func(p ...string) string {
		return "concat(" + strings.Join(p, ",") + ")"
	},
	Limit:      func(sql string, off int) string { return fmt.Sprintf("%s LIMIT %d,1", sql, off) },
	StrLit:     lit,
	Ident:      func(s string) string { return "`" + strings.ReplaceAll(s, "`", "``") + "`" },
	Versao:     "@@version",
	BancoAtual: "database()",
	Usuario:    "user()",
	MultiDB:    true,
	ListaDBs:   "SELECT schema_name FROM information_schema.schemata",
	ListaTabs: func(db string) string {
		return "SELECT table_name FROM information_schema.tables WHERE table_schema=" + lit(db)
	},
	ListaCols: func(db, tab string) string {
		return "SELECT concat(column_name,'|',data_type) FROM information_schema.columns WHERE table_schema=" +
			lit(db) + " AND table_name=" + lit(tab) + " ORDER BY ordinal_position"
	},
	Qualifica: func(db, tab string) string {
		return "`" + strings.ReplaceAll(db, "`", "``") + "`.`" + strings.ReplaceAll(tab, "`", "``") + "`"
	},
}

var dialPostgres = &Dialect{
	Nome:     "postgres",
	SondaV:   "length(current_setting('server_version'))>0",
	SondaF:   "length(current_setting('server_version'))<0",
	Erro:     "CAST('sqlidump' AS INTEGER)",
	Length:   func(e string) string { return fmt.Sprintf("length((%s))", e) },
	CharAt:   func(e string, p int) string { return fmt.Sprintf("ascii(substr((%s),%d,1))", e, p) },
	AsText:   func(e string) string { return fmt.Sprintf("CAST((%s) AS TEXT)", e) },
	Coalesce: func(e, alt string) string { return fmt.Sprintf("coalesce(%s,%s)", e, alt) },
	Hex:      func(e string) string { return fmt.Sprintf("encode((%s)::bytea,'hex')", e) },
	Concat: func(p ...string) string {
		return strings.Join(p, "||")
	},
	Limit:      func(sql string, off int) string { return fmt.Sprintf("%s LIMIT 1 OFFSET %d", sql, off) },
	StrLit:     lit,
	Ident:      func(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` },
	Versao:     "version()",
	BancoAtual: "current_database()",
	Usuario:    "current_user",
	MultiDB:    true,
	ListaDBs:   "SELECT schema_name FROM information_schema.schemata",
	ListaTabs: func(db string) string {
		return "SELECT table_name FROM information_schema.tables WHERE table_schema=" + lit(db)
	},
	ListaCols: func(db, tab string) string {
		return "SELECT column_name||'|'||data_type FROM information_schema.columns WHERE table_schema=" +
			lit(db) + " AND table_name=" + lit(tab) + " ORDER BY ordinal_position"
	},
	Qualifica: func(db, tab string) string {
		return `"` + strings.ReplaceAll(db, `"`, `""`) + `"."` + strings.ReplaceAll(tab, `"`, `""`) + `"`
	},
}

var dialMSSQL = &Dialect{
	Nome:     "mssql",
	SondaV:   "len(@@version)>0",
	SondaF:   "len(@@version)<0",
	Erro:     "CAST('sqlidump' AS INT)",
	Length:   func(e string) string { return fmt.Sprintf("datalength(CAST((%s) AS VARCHAR(MAX)))", e) },
	CharAt:   func(e string, p int) string { return fmt.Sprintf("unicode(substring((%s),%d,1))", e, p) },
	AsText:   func(e string) string { return fmt.Sprintf("CAST((%s) AS VARCHAR(MAX))", e) },
	Coalesce: func(e, alt string) string { return fmt.Sprintf("isnull(%s,%s)", e, alt) },
	Hex:      func(e string) string { return fmt.Sprintf("CONVERT(VARCHAR(MAX),CAST((%s) AS VARBINARY(MAX)),2)", e) },
	Concat: func(p ...string) string {
		return strings.Join(p, "+")
	},
	Limit: func(sql string, off int) string {
		return fmt.Sprintf("%s OFFSET %d ROWS FETCH NEXT 1 ROWS ONLY", sql, off)
	},
	StrLit:     lit,
	Ident:      func(s string) string { return "[" + strings.ReplaceAll(s, "]", "]]") + "]" },
	Versao:     "@@version",
	BancoAtual: "db_name()",
	Usuario:    "system_user",
	MultiDB:    true,
	ListaDBs:   "SELECT name FROM master..sysdatabases",
	ListaTabs: func(db string) string {
		return "SELECT table_name FROM " + db + ".information_schema.tables"
	},
	ListaCols: func(db, tab string) string {
		return "SELECT column_name+'|'+data_type FROM " + db + ".information_schema.columns WHERE table_name=" +
			lit(tab) + " ORDER BY ordinal_position"
	},
	Qualifica: func(db, tab string) string {
		return "[" + strings.ReplaceAll(db, "]", "]]") + "]..[" + strings.ReplaceAll(tab, "]", "]]") + "]"
	},
}

var dialetos = []*Dialect{dialSQLite, dialMSSQL, dialPostgres, dialMySQL}

func dialetoPorNome(n string) *Dialect {
	for _, d := range dialetos {
		if d.Nome == n {
			return d
		}
	}
	return nil
}

func nomesDialetos() string {
	var n []string
	for _, d := range dialetos {
		n = append(n, d.Nome)
	}
	return strings.Join(n, ", ")
}
