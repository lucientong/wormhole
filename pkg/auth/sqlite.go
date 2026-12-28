package auth

import (
	"database/sql"
	"errors"
	"net/url"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite" // Register the pure Go SQLite driver.
)

// openSQLite serializes each store's operations on one connection. This keeps
// :memory: private and avoids competing writers within a store. The DSN also
// initializes replacement connections and writers sharing a file across stores.
func openSQLite(path string) (*sql.DB, error) {
	dsn, err := sqliteDSN(path)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	return db, nil
}

func sqliteDSN(path string) (string, error) {
	const pragmas = "_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"
	if path == ":memory:" {
		return "file::memory:?" + pragmas, nil
	}
	if strings.IndexByte(path, 0) >= 0 {
		return "", errors.New("invalid SQLite path containing NUL")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return sqliteFileURI(filepath.ToSlash(abs)) + "?" + pragmas + "&_pragma=journal_mode(WAL)", nil
}

// sqliteFileURI accepts an absolute, slash-separated filename, never a DSN.
func sqliteFileURI(path string) string {
	if len(path) >= 3 && path[1:3] == ":/" {
		path = "/" + path
	}
	return (&url.URL{Scheme: "file", Path: path}).String()
}
