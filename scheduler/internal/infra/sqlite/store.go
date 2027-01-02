// SPDX-License-Identifier: Apache-2.0

// Package sqlite is the SQLite adapter for nexus's storage ports.
package sqlite

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"net/url"
	"strings"

	"github.com/pressly/goose/v3"
	"maragu.dev/goqite"
	_ "modernc.org/sqlite" // CGO-free driver

	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlstore"
)

//go:embed migrations/*.sql
var migrations embed.FS

// Store implements domain.Store on SQLite.
type Store struct {
	*sqlstore.Store
}

func newStore(db *sql.DB) *Store {
	return &Store{sqlstore.New(db, sqlstore.Dialect{
		Queue: goqite.SQLFlavorSQLite,
		PlacedBy: func(head string) (string, []any) {
			return "json_extract(spec, '$.placed_by.head') = ?", []any{head}
		},
		IsDuplicate: func(err error) bool {
			return strings.Contains(err.Error(), "UNIQUE") || strings.Contains(err.Error(), "PRIMARY KEY")
		},
		IsNoTable: func(err error) bool { return strings.Contains(err.Error(), "no such table") },
	})}
}

// Open opens (and migrates) the database at path. An empty path is an in-memory database.
func Open(path string) (*Store, error) {
	dsn := path
	if dsn == "" {
		dsn = ":memory:"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite requires single-writer serialization
	for _, pragma := range []string{"journal_mode=WAL", "foreign_keys=ON", "busy_timeout=5000", "synchronous=NORMAL", "cache_size=-2000"} {
		if _, err := db.Exec("PRAGMA " + pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("set %s: %w", pragma, err)
		}
	}
	fsys, err := fs.Sub(migrations, "migrations")
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrations fs: %w", err)
	}
	provider, err := goose.NewProvider(goose.DialectSQLite3, db, fsys)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("goose provider: %w", err)
	}
	if _, err := provider.Up(context.Background()); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("run migrations: %w", err)
	}
	return newStore(db), nil
}

// OpenReadOnly opens an existing SQLite database in read-only mode without creating it or
// running schema migrations.
func OpenReadOnly(path string) (*Store, error) {
	u := &url.URL{
		Scheme:   "file",
		Path:     path,
		RawQuery: "mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(ON)",
	}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return newStore(db), nil
}
