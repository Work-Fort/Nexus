// SPDX-License-Identifier: Apache-2.0

// Package postgres is the PostgreSQL adapter for the scheduler's storage ports, for a broker
// that keeps nothing on its own disk. The ports shared with SQLite are implemented in
// sqlstore; this package adds what a database outside the daemon needs: a leader lock, the
// fencing of every write by the leadership's epoch, and the records of cloud steps.
package postgres

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"maragu.dev/goqite"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlstore"
)

//go:embed migrations/*.sql
var migrations embed.FS

// migrationsTable keeps the scheduler's migrations apart from those of the VM service, which
// may use the same database (goose's default table).
const migrationsTable = "scheduler_goose_db_version"

// defaultMaxConns is the size of the pool when the DSN has no pool_max_conns.
const defaultMaxConns = 16

// Store implements domain.Store and the scheduler's other storage ports on PostgreSQL.
type Store struct {
	*sqlstore.Store
	db   *sql.DB
	pool *pgxpool.Pool
	lead *leadership // nil: read only
}

// Open connects to dsn, waits until this daemon leads the database (one daemon does at a
// time; ctx ends the wait), and migrates it. The DSN has to reach PostgreSQL itself or a
// pooler in session mode: the leader lock belongs to a session.
func Open(ctx context.Context, dsn string, log *slog.Logger) (*Store, error) {
	cfg, err := parse(dsn)
	if err != nil {
		return nil, err
	}
	conn, keys, err := waitForLock(ctx, cfg.ConnConfig, log)
	if err != nil {
		return nil, fmt.Errorf("open postgres: %w", err)
	}
	s, err := connect(ctx, cfg, keys)
	if err != nil {
		closeConn(conn)
		return nil, err
	}
	// only the leader migrates, so two daemons never do so at once
	if err = migrate(ctx, s.db); err == nil {
		s.lead, err = lead(ctx, conn)
	}
	if err != nil {
		s.closePool()
		closeConn(conn)
		return nil, err
	}
	log.Info("leading the scheduler database", "epoch", s.lead.epoch)
	return s, nil
}

// OpenReadOnly connects to dsn without taking the leadership or migrating. Writes are refused.
func OpenReadOnly(ctx context.Context, dsn string) (*Store, error) {
	cfg, err := parse(dsn)
	if err != nil {
		return nil, err
	}
	cfg.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
	return connect(ctx, cfg, lockKeys{})
}

func parse(dsn string) (*pgxpool.Config, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("open postgres: %w", err) // pgx leaves the password out
	}
	if !strings.Contains(dsn, "pool_max_conns") {
		cfg.MaxConns = defaultMaxConns
	}
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, sessionSettings)
		return err
	}
	return cfg, nil
}

func connect(ctx context.Context, cfg *pgxpool.Config, keys lockKeys) (*Store, error) {
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("open postgres: %w", err)
	}
	s := &Store{pool: pool, db: stdlib.OpenDBFromPool(pool)}
	s.Store = sqlstore.New(s.db, sqlstore.Dialect{
		Queue:   goqite.SQLFlavorPostgreSQL,
		Rewrite: rewrite,
		Guard: func(ctx context.Context, tx *sql.Tx, serialize bool) error {
			if s.lead == nil {
				return domain.ErrNotLeader
			}
			if serialize {
				if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", keys.writer); err != nil {
					return fmt.Errorf("wait for the other writers: %w", err)
				}
			}
			return s.lead.fence(ctx, tx)
		},
		// the store compares the head itself: a cast of spec to JSON would fail the whole
		// query on one row that is not valid
		PlacedBy:    func(string) (string, []any) { return `spec LIKE '%"placed_by"%'`, nil },
		IsDuplicate: func(err error) bool { return hasCode(err, "23505") },
		IsNoTable:   func(err error) bool { return hasCode(err, "42P01") },
	})
	if err := pool.Ping(ctx); err != nil {
		s.closePool()
		return nil, fmt.Errorf("open postgres: %w", err)
	}
	return s, nil
}

func migrate(ctx context.Context, db *sql.DB) error {
	fsys, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return fmt.Errorf("migrations fs: %w", err)
	}
	provider, err := goose.NewProvider(goose.DialectPostgres, db, fsys, goose.WithTableName(migrationsTable))
	if err != nil {
		return fmt.Errorf("goose provider: %w", err)
	}
	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("run migrations: %w", err)
	}
	return nil
}

// Leadership is the hold this store has on the database; nil when it only reads.
func (s *Store) Leadership() domain.Leadership {
	if s.lead == nil {
		return nil
	}
	return s.lead
}

// Ping fails when the database does not answer, and for good once the leadership is lost.
func (s *Store) Ping(ctx context.Context) error {
	if s.lead != nil {
		if err := s.lead.Err(); err != nil {
			return err
		}
	}
	return s.pool.Ping(ctx)
}

// Close ends the connections and then gives up the leadership.
func (s *Store) Close() error {
	s.closePool()
	if s.lead != nil {
		s.lead.release()
	}
	return nil
}

// closePool closes the pool. It waits for the statements under way, but not for long: a stuck
// one must not keep the leader lock, and the fence refuses it once another daemon leads.
func (s *Store) closePool() {
	_ = s.db.Close()
	done := make(chan struct{})
	go func() { s.pool.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
	}
}

func hasCode(err error, code string) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == code
}

// cleanText drops what PostgreSQL refuses in text: NUL bytes and invalid UTF-8.
func cleanText(s string) string {
	return strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "\uFFFD")
}

// rewrite numbers the ? placeholders outside quotes and turns the arguments into what
// PostgreSQL takes: booleans are 0 or 1 in the shared tables, and text is cleaned.
func rewrite(query string, args []any) (string, []any) {
	var b strings.Builder
	b.Grow(len(query) + 2*len(args))
	n, quoted := 0, false
	for i := 0; i < len(query); i++ {
		switch c := query[i]; {
		case c == '\'':
			quoted = !quoted
			b.WriteByte(c)
		case c == '?' && !quoted:
			n++
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
		default:
			b.WriteByte(c)
		}
	}
	out := make([]any, len(args))
	for i, a := range args {
		switch v := reflect.ValueOf(a); v.Kind() {
		case reflect.Bool:
			out[i] = int64(0)
			if v.Bool() {
				out[i] = int64(1)
			}
		case reflect.String:
			out[i] = cleanText(v.String())
		default:
			out[i] = a
		}
	}
	return b.String(), out
}
