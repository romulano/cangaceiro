package store

import (
	"database/sql"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"os"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

func OpenDB(path string) (*sql.DB, error) {
	dsn := path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := Migrate(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrations de %s: %w", path, err)
	}
	return db, nil
}

func Migrate(db *sql.DB) ([]string, error) {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS migrations (
		name       TEXT PRIMARY KEY,
		applied_at TEXT NOT NULL
	)`); err != nil {
		return nil, err
	}
	applied := map[string]bool{}
	rows, err := db.Query(`SELECT name FROM migrations`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return nil, err
		}
		applied[name] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return nil, err
	}
	var ran []string
	for _, e := range entries {
		name := strings.TrimSuffix(e.Name(), ".sql")
		if e.IsDir() || name == e.Name() || applied[name] {
			continue
		}
		body, err := migrationsFS.ReadFile("migrations/" + e.Name())
		if err != nil {
			return ran, err
		}
		tx, err := db.Begin()
		if err != nil {
			return ran, err
		}
		if _, err := tx.Exec(string(body)); err != nil {
			tx.Rollback()
			return ran, fmt.Errorf("%s: %w", name, err)
		}
		if _, err := tx.Exec(`INSERT INTO migrations (name, applied_at) VALUES (?, ?)`, name, time.Now().Format(time.RFC3339)); err != nil {
			tx.Rollback()
			return ran, fmt.Errorf("%s: %w", name, err)
		}
		if err := tx.Commit(); err != nil {
			return ran, fmt.Errorf("%s: %w", name, err)
		}
		ran = append(ran, name)
	}
	return ran, nil
}

func tagsToJSON(tags []string) string {
	if len(tags) == 0 {
		return "[]"
	}
	b, err := json.Marshal(tags)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func tagsFromJSON(s string) []string {
	var tags []string
	if json.Unmarshal([]byte(s), &tags) != nil || len(tags) == 0 {
		return nil
	}
	return tags
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func migrateLegacyJSONL(db *sql.DB, legacy string, insert func(tx *sql.Tx, line []byte) error) error {
	if legacy == "" {
		return nil
	}
	if _, err := os.Stat(legacy); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	var insErr error
	if err := loadJSONL(legacy, func(line []byte) {
		if insErr == nil {
			insErr = insert(tx, line)
		}
	}); err != nil {
		tx.Rollback()
		return err
	}
	if insErr != nil {
		tx.Rollback()
		return fmt.Errorf("migrando %s: %w", legacy, insErr)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if err := os.Rename(legacy, legacy+".migrado"); err != nil {
		log.Printf("migrei %s para o SQLite mas não renomeei o arquivo: %v", legacy, err)
	}
	return nil
}

func logDBErr(what string, err error) {
	if err != nil {
		log.Printf("sqlite: %s: %v", what, err)
	}
}
