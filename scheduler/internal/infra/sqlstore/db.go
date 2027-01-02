// SPDX-License-Identifier: Apache-2.0

// Package sqlstore implements the scheduler's storage ports once, for every SQL database it
// runs on. The adapters (sqlite, postgres) open the database, run their migrations and say in
// a Dialect how it differs; the statements, and with them the isolated ledger's fences, are
// the same everywhere. Statements are written with ? placeholders.
package sqlstore

import (
	"context"
	"database/sql"

	"maragu.dev/goqite"
)

// Dialect is what differs between the databases.
type Dialect struct {
	// Queue is the goqite flavor of the delivery queues kept in the database.
	Queue goqite.SQLFlavor
	// Rewrite turns a statement with ? placeholders and its arguments into what the driver
	// takes. Nil: they are passed on as they are.
	Rewrite func(query string, args []any) (string, []any)
	// Guard runs first in every write transaction, and with it every write, and refuses it
	// with an error (a database that several daemons can reach fences out former leaders).
	// serialize: the transaction reads before it writes, so it must not overlap another such
	// transaction. Nil: the database has one writer, and nothing to fence.
	Guard func(ctx context.Context, tx *sql.Tx, serialize bool) error
	// PlacedBy is the condition on jobs that head placed, with its arguments. It may let
	// other jobs through, never leave one out.
	PlacedBy func(head string) (cond string, args []any)
	// IsDuplicate and IsNoTable recognize the driver's errors.
	IsDuplicate, IsNoTable func(error) bool
}

func (d *Dialect) rewrite(query string, args []any) (string, []any) {
	if d.Rewrite == nil {
		return query, args
	}
	return d.Rewrite(query, args)
}

// Querier runs statements: the database, one of its connections or a transaction.
type Querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// rewriter applies the dialect to the statements run on q.
type rewriter struct {
	q Querier
	d *Dialect
}

func (r rewriter) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	query, args = r.d.rewrite(query, args)
	return r.q.ExecContext(ctx, query, args...)
}

func (r rewriter) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	query, args = r.d.rewrite(query, args)
	return r.q.QueryContext(ctx, query, args...)
}

func (r rewriter) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	query, args = r.d.rewrite(query, args)
	return r.q.QueryRowContext(ctx, query, args...)
}

// database is the connection pool seen through the dialect. Its Query methods only read:
// a statement that writes goes through ExecContext, begin or serialized, which are guarded.
type database struct {
	rewriter
	raw *sql.DB
}

// ExecContext runs one write, guarded.
func (db *database) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	if db.d.Guard == nil {
		return db.rewriter.ExecContext(ctx, query, args...)
	}
	tx, err := db.raw.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := db.d.Guard(ctx, tx, false); err != nil {
		return nil, err
	}
	res, err := rewriter{tx, db.d}.ExecContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	return res, tx.Commit()
}

// transaction is a transaction seen through the dialect.
type transaction struct {
	rewriter
	raw *sql.Tx
}

func (t *transaction) Commit() error   { return t.raw.Commit() }
func (t *transaction) Rollback() error { return t.raw.Rollback() }

// begin starts a guarded write transaction that overlaps no other one.
func (db *database) begin(ctx context.Context) (*transaction, error) {
	tx, err := db.raw.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	if db.d.Guard != nil {
		if err := db.d.Guard(ctx, tx, true); err != nil {
			_ = tx.Rollback()
			return nil, err
		}
	}
	return &transaction{rewriter{tx, db.d}, tx}, nil
}

// serialized runs fn in a write transaction that is serialized against every other one from
// its first read on, and commits it when fn returns nil.
func (db *database) serialized(ctx context.Context, fn func(c Querier) error) (err error) {
	if db.d.Guard != nil {
		tx, err := db.begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		if err := fn(tx); err != nil {
			return err
		}
		return tx.Commit()
	}
	// SQLite: BEGIN IMMEDIATE takes the write lock before the first read
	c, err := db.raw.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if _, err = c.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_, _ = c.ExecContext(context.WithoutCancel(ctx), "ROLLBACK")
			return
		}
		_, err = c.ExecContext(ctx, "COMMIT")
	}()
	return fn(rewriter{c, db.d})
}

// snapshot runs fn, which only reads, on one consistent view of the database.
func (db *database) snapshot(ctx context.Context, fn func(c Querier) error) error {
	opts := &sql.TxOptions{ReadOnly: true}
	if db.d.Guard != nil {
		opts.Isolation = sql.LevelRepeatableRead // SQLite's transactions are snapshots already
	}
	tx, err := db.raw.BeginTx(ctx, opts)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(rewriter{tx, db.d}); err != nil {
		return err
	}
	return tx.Commit()
}

// New returns a store over an open, migrated database.
func New(db *sql.DB, d Dialect) *Store {
	return &Store{db: &database{rewriter{db, &d}, db}}
}

// QueueFlavor is the goqite flavor for queues in DB.
func (s *Store) QueueFlavor() goqite.SQLFlavor { return s.db.d.Queue }
