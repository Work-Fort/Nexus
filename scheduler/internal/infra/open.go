// SPDX-License-Identifier: Apache-2.0

// Package infra opens the scheduler's store on the configured database.
package infra

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"

	"maragu.dev/goqite"

	"github.com/Work-Fort/Nexus/scheduler/internal/config"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/postgres"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/webhooks"
)

// Store is every storage port the daemon uses, and the database for the delivery queues.
type Store interface {
	domain.Store
	domain.BlobStore
	domain.PolicyStore
	domain.APIKeyStore
	domain.JobEventLedger
	domain.IsolatedLedger
	domain.IsolatedExecutor
	domain.IsolatedLoopStore
	domain.ChannelGrantStore
	webhooks.Store
	IsolatedHeadIntent(ctx context.Context, id string) (domain.IsolatedHeadIntent, error)
	IsolatedHeadJob(ctx context.Context, id string) ([]byte, domain.IsolationReq, error)
	CASIsolatedHeadIntent(ctx context.Context, id string, basedOn, next domain.IsolatedHeadIntent, entries ...domain.IsolatedHistoryEntry) error
	RecordIsolatedHistory(ctx context.Context, e domain.IsolatedHistoryEntry) error
	IsolatedHistory(ctx context.Context, headJob string, gen uint64) ([]domain.IsolatedHistoryEntry, error)
	DB() *sql.DB
	QueueFlavor() goqite.SQLFlavor
}

// Open opens the database of cfg and brings its schema up to date. On PostgreSQL it first
// waits until this daemon leads the database, and returns that leadership; a SQLite file
// belongs to the one daemon that locked it, and the leadership is nil.
func Open(ctx context.Context, cfg *config.Config, log *slog.Logger) (Store, domain.Leadership, error) {
	if cfg.PostgresDB() {
		s, err := postgres.Open(ctx, cfg.DB, log)
		if err != nil {
			return nil, nil, err
		}
		return s, s.Leadership(), nil
	}
	s, err := sqlite.Open(cfg.DB)
	if err != nil {
		return nil, nil, err
	}
	return s, nil, nil
}

// OpenReadOnly opens the database of cfg without changing it.
func OpenReadOnly(ctx context.Context, cfg *config.Config) (Store, error) {
	if cfg.PostgresDB() {
		return postgres.OpenReadOnly(ctx, cfg.DB)
	}
	s, err := sqlite.OpenReadOnly(cfg.DB)
	if err != nil {
		return nil, fmt.Errorf("open config db %s: %w", cfg.DB, err)
	}
	return s, nil
}
