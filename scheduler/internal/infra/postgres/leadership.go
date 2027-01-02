// SPDX-License-Identifier: Apache-2.0
package postgres

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

const (
	// leaderRetry is the time between two tries of a candidate to get the leader lock.
	leaderRetry = time.Second
	// leaderCheck is how often the leader checks its lock, leaderCheckTimeout how long the
	// answer may take. A closed connection is noticed at once; these find a silent one,
	// before the server gives up on it (sessionSettings) and lets another daemon lead.
	leaderCheck        = 2 * time.Second
	leaderCheckTimeout = 5 * time.Second
)

// sessionSettings make the server notice within about 25 seconds that a client is gone, so
// neither the leader lock nor the rows an unfinished transaction holds stay locked for hours.
const sessionSettings = `SET tcp_keepalives_idle = 10; SET tcp_keepalives_interval = 5; SET tcp_keepalives_count = 3;
	SET tcp_user_timeout = 25000; SET idle_in_transaction_session_timeout = 30000`

// leadership is a held leader lock: a session advisory lock on a connection of its own, which
// never goes through the pool, and the epoch taken with it.
type leadership struct {
	conn  *pgx.Conn
	epoch int64

	mu   sync.Mutex
	err  error
	lost chan struct{}

	stop context.CancelFunc
	done chan struct{}
}

var _ domain.Leadership = (*leadership)(nil)

func (l *leadership) Epoch() int64          { return l.epoch }
func (l *leadership) Lost() <-chan struct{} { return l.lost }

func (l *leadership) Err() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}

// lose ends the leadership for good; the first cause stays.
func (l *leadership) lose(cause error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err == nil {
		l.err = fmt.Errorf("%w: %w", domain.ErrLeadershipLost, cause)
		close(l.lost)
	}
}

// lockKeys are the advisory lock keys of a schema: advisory locks are shared by the whole
// database, and it may hold a scheduler in each of several schemas.
type lockKeys struct{ leader, writer int64 }

func keysOf(schema string) lockKeys {
	key := func(name string) int64 {
		sum := sha256.Sum256([]byte("nexus-scheduler/" + name + "/" + schema))
		return int64(binary.BigEndian.Uint64(sum[:8]))
	}
	return lockKeys{leader: key("leader"), writer: key("writer")}
}

// connectLeader opens the connection that will hold the lock.
func connectLeader(ctx context.Context, cfg *pgx.ConnConfig) (*pgx.Conn, lockKeys, error) {
	conn, err := pgx.ConnectConfig(ctx, cfg.Copy())
	if err != nil {
		return nil, lockKeys{}, err
	}
	var schema string
	if _, err = conn.Exec(ctx, sessionSettings+"; SET idle_session_timeout = 0"); err == nil {
		err = conn.QueryRow(ctx, "SELECT COALESCE(current_schema(), '')").Scan(&schema)
	}
	if err == nil && schema == "" {
		err = errors.New("no schema of the search_path exists")
	}
	if err != nil {
		closeConn(conn)
		return nil, lockKeys{}, err
	}
	return conn, keysOf(schema), nil
}

func closeConn(conn *pgx.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = conn.Close(ctx)
}

// waitForLock returns a connection that holds the leader lock. While another daemon leads it
// waits as a candidate, until ctx ends.
func waitForLock(ctx context.Context, cfg *pgx.ConnConfig, log *slog.Logger) (*pgx.Conn, lockKeys, error) {
	conn, keys, err := connectLeader(ctx, cfg)
	if err != nil {
		return nil, keys, err // a first connection that fails is a wrong setup, not a wait
	}
	waiting := false
	for {
		if conn != nil {
			var got bool
			if err = conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", keys.leader).Scan(&got); err == nil && got {
				return conn, keys, nil
			}
			if err != nil {
				closeConn(conn)
				conn = nil
			}
		}
		if !waiting && err == nil {
			waiting = true
			log.Info("another daemon leads the scheduler database: waiting to take over")
		}
		select {
		case <-ctx.Done():
			if conn != nil {
				closeConn(conn)
			}
			return nil, keys, fmt.Errorf("wait for the leadership: %w", ctx.Err())
		case <-time.After(leaderRetry):
		}
		if conn == nil {
			if conn, keys, err = connectLeader(ctx, cfg); err != nil {
				conn = nil
				log.Warn("connect to the scheduler database as a candidate", "error", err)
			}
		}
	}
}

// lead takes the next epoch on conn, which holds the leader lock, and starts to watch the
// lock. From here on the writes of every earlier leader are refused.
func lead(ctx context.Context, conn *pgx.Conn) (*leadership, error) {
	holder, _ := os.Hostname()
	l := &leadership{conn: conn, lost: make(chan struct{}), done: make(chan struct{})}
	if err := conn.QueryRow(ctx, `INSERT INTO scheduler_leadership (id, epoch, holder) VALUES (1, 1, $1)
		ON CONFLICT (id) DO UPDATE SET epoch = scheduler_leadership.epoch + 1, holder = excluded.holder, acquired_at = now()
		RETURNING epoch`, fmt.Sprintf("%s/%d", holder, os.Getpid())).Scan(&l.epoch); err != nil {
		return nil, fmt.Errorf("take the next leadership epoch: %w", err)
	}
	wctx, stop := context.WithCancel(context.Background())
	l.stop = stop
	go l.watch(wctx)
	return l, nil
}

// watch keeps a read on the connection, which fails at once when the connection closes (and
// the server frees the lock), and checks it at every leaderCheck.
func (l *leadership) watch(ctx context.Context) {
	defer close(l.done)
	for {
		rctx, cancel := context.WithTimeout(ctx, leaderCheck)
		err := l.conn.PgConn().WaitForNotification(rctx)
		cancel()
		if ctx.Err() != nil {
			return
		}
		if l.conn.IsClosed() {
			l.lose(fmt.Errorf("the connection that holds the leader lock closed: %w", err))
			return
		}
		qctx, cancel := context.WithTimeout(ctx, leaderCheckTimeout)
		var epoch int64
		err = l.conn.QueryRow(qctx, "SELECT epoch FROM scheduler_leadership WHERE id = 1").Scan(&epoch)
		cancel()
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			l.lose(fmt.Errorf("check the leader lock: %w", err))
			return
		}
		if epoch != l.epoch {
			l.lose(fmt.Errorf("epoch %d was taken over by epoch %d", l.epoch, epoch))
			return
		}
	}
}

// release gives the lock back: another daemon can lead at once.
func (l *leadership) release() {
	l.stop()
	<-l.done
	l.mu.Lock()
	if l.err == nil { // given up, not lost: Lost stays open
		l.err = fmt.Errorf("%w: the store was closed", domain.ErrLeadershipLost)
	}
	l.mu.Unlock()
	closeConn(l.conn)
}

// fence refuses a write transaction of a leader that is no longer one. The share lock on the
// row holds back a new leader until this transaction ends, so the epoch cannot change between
// this check and the commit.
func (l *leadership) fence(ctx context.Context, tx *sql.Tx) error {
	if err := l.Err(); err != nil {
		return err
	}
	var epoch int64
	if err := tx.QueryRowContext(ctx, "SELECT epoch FROM scheduler_leadership WHERE id = 1 FOR SHARE").Scan(&epoch); err != nil {
		return fmt.Errorf("check the leadership epoch: %w", err)
	}
	if epoch != l.epoch {
		l.lose(fmt.Errorf("epoch %d was taken over by epoch %d", l.epoch, epoch))
		return l.Err()
	}
	return nil
}
