// Package sqlite is the SQLite adapter for nexus's storage ports.
package sqlite

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite" // CGO-free driver

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

//go:embed migrations/*.sql
var migrations embed.FS

// Store implements domain.Store on SQLite.
type Store struct {
	db *sql.DB
}

var _ domain.Store = (*Store)(nil)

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
	return &Store{db: db}, nil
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
	return &Store{db: db}, nil
}

// LatestAttempt returns the newest job of a retry chain: the job rootID or the job requeued
// from it with the highest attempt. ErrNotFound when the chain has none.
func (s *Store) LatestAttempt(ctx context.Context, rootID string) (*domain.Job, error) {
	if err := s.guardLegacyID(ctx, "latest attempt of", rootID); err != nil {
		return nil, err
	}
	j, err := scanJob(s.db.QueryRowContext(ctx, "SELECT "+jobColumns+" FROM jobs WHERE id = ? OR retry_of = ? ORDER BY attempt DESC, submitted_at DESC LIMIT 1", rootID, rootID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("latest attempt of %s: %w", rootID, err)
	}
	return j, nil
}

// notIsolated excludes legacy rows whose id the isolated tables also hold (a downgrade
// collision): legacy scans never pick, list or run them.
const notIsolated = " AND id NOT IN (SELECT id FROM isolated_jobs) AND id NOT IN (SELECT member_job_id FROM isolated_placement_attempts)"

// guardLegacyID fails closed with ErrIsolatedAmbiguous when a legacy by-id lookup or control
// names an id the isolated tables also hold, instead of reading or mutating the legacy row.
func (s *Store) guardLegacyID(ctx context.Context, op, id string) error {
	amb, err := s.LegacyIDIsAmbiguous(ctx, id)
	if err != nil {
		return fmt.Errorf("%s %s: %w", op, id, err)
	}
	if amb {
		return fmt.Errorf("%s %s: %w", op, id, domain.ErrIsolatedAmbiguous)
	}
	return nil
}

// DB exposes the connection for adapters that share the database (the notification outbox).
func (s *Store) DB() *sql.DB { return s.db }

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// NewID returns a prefixed UUID.
func NewID(prefix string) string { return fmt.Sprintf("%s_%s", prefix, uuid.New().String()) }

const queueOrder = "priority DESC, position ASC, (server_key = ?) DESC, submitted_at ASC, id ASC"

const jobColumns = "id, owner, submitted_by, hive_project_id, priority, position, attempt, retry_of, state, server_key, error, cancel_requested, submitted_at, started_at, finished_at, spec, run"

func nanos(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UnixNano()
}

// corruptSpecError says a stored job spec is not decodable JSON.
type corruptSpecError struct {
	id  string
	err error
}

func (e *corruptSpecError) Error() string { return fmt.Sprintf("stored spec of %s: %v", e.id, e.err) }
func (e *corruptSpecError) Unwrap() error { return e.err }

// skippable reports whether err only says a stored spec is unreadable; the row is logged and
// left out of listings so that one bad row does not hide the others.
func skippable(err error) bool {
	var c *corruptSpecError
	if errors.As(err, &c) {
		slog.Error("skipping job with an unreadable stored spec", "job", c.id, "err", c.err)
		return true
	}
	return false
}

type scanner interface{ Scan(dest ...any) error }

func scanJob(row scanner) (*domain.Job, error) {
	var j domain.Job
	var state, cancel int
	var submitted int64
	var started, finished sql.NullInt64
	var spec, run string
	if err := row.Scan(&j.ID, &j.Owner, &j.SubmittedBy, &j.HiveProjectID, &j.Priority, &j.Position, &j.Attempt, &j.RetryOf, &state, &j.ServerKey, &j.Error, &cancel, &submitted, &started, &finished, &spec, &run); err != nil {
		return nil, err
	}
	j.State, j.CancelRequested, j.SubmittedAt = domain.JobState(state), cancel != 0, time.Unix(0, submitted).UTC()
	if started.Valid {
		t := time.Unix(0, started.Int64).UTC()
		j.StartedAt = &t
	}
	if finished.Valid {
		t := time.Unix(0, finished.Int64).UTC()
		j.FinishedAt = &t
	}
	if err := json.Unmarshal([]byte(spec), &j.Spec); err != nil {
		// The spec cannot be decoded at all (corrupt JSON). Hand back the job with only its id
		// so it can still be shown and cancelled; callers that list jobs skip it.
		j.Spec = domain.JobSpec{ID: j.ID}
		return &j, &corruptSpecError{id: j.ID, err: err}
	}
	if err := json.Unmarshal([]byte(run), &j.Run); err != nil {
		return nil, fmt.Errorf("stored run record of %s: %w", j.ID, err)
	}
	domain.SyncWaiting(&j)
	return &j, nil
}

func (s *Store) CreateJob(ctx context.Context, j *domain.Job) error {
	if j.ID == "" {
		j.ID = NewID("job")
	}
	j.Spec.ID = j.ID
	if j.SubmittedAt.IsZero() {
		j.SubmittedAt = time.Now().UTC()
	}
	spec, err := json.Marshal(j.Spec)
	if err != nil {
		return fmt.Errorf("create job %s: %w", j.ID, err)
	}
	run, err := json.Marshal(j.Run)
	if err != nil {
		return fmt.Errorf("create job %s: %w", j.ID, err)
	}
	if j.Attempt < 1 {
		j.Attempt = 1
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("create job %s: %w", j.ID, err)
	}
	defer func() { _ = tx.Rollback() }()
	// ids are unique across legacy and isolated storage (checked in the same transaction)
	var iso int
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM isolated_jobs WHERE id = ?) +
	  (SELECT COUNT(*) FROM isolated_placement_attempts WHERE member_job_id = ?)`, j.ID, j.ID).Scan(&iso); err != nil {
		return fmt.Errorf("create job %s: %w", j.ID, err)
	}
	if iso > 0 {
		return fmt.Errorf("create job %s: %w", j.ID, domain.ErrAlreadyExists)
	}
	_, err = tx.ExecContext(ctx,
		"INSERT INTO jobs (id, owner, submitted_by, hive_project_id, priority, attempt, retry_of, state, server_key, submitted_at, spec, run, lane) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		j.ID, j.Owner, j.SubmittedBy, j.HiveProjectID, j.Priority, j.Attempt, j.RetryOf, int(domain.JobPending), j.ServerKey, j.SubmittedAt.UnixNano(), string(spec), string(run), j.Spec.LaneName())
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") || strings.Contains(err.Error(), "PRIMARY KEY") {
			return fmt.Errorf("create job %s: %w", j.ID, domain.ErrAlreadyExists)
		}
		return fmt.Errorf("create job %s: %w", j.ID, err)
	}
	for k, v := range j.Spec.Labels {
		if _, err := tx.ExecContext(ctx, "INSERT INTO job_labels (job_id, key, value) VALUES (?, ?, ?)", j.ID, k, v); err != nil {
			return fmt.Errorf("create job %s: label %s: %w", j.ID, k, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("create job %s: %w", j.ID, err)
	}
	j.State = domain.JobPending
	return nil
}

func (s *Store) GetJob(ctx context.Context, id string) (*domain.Job, error) {
	j, err := scanJob(s.db.QueryRowContext(ctx, "SELECT "+jobColumns+" FROM jobs WHERE id = ?", id))
	if j != nil && skippable(err) {
		return j, nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("get job %s: %w", id, domain.ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("get job %s: %w", id, err)
	}
	// an id an older binary created in jobs while isolated storage holds it too (a downgrade
	// collision): every legacy lookup and control fails closed instead of reading either row
	if amb, aerr := s.LegacyIDIsAmbiguous(ctx, id); aerr != nil {
		return nil, fmt.Errorf("get job %s: %w", id, aerr)
	} else if amb {
		return nil, fmt.Errorf("get job %s: %w", id, domain.ErrIsolatedAmbiguous)
	}
	return j, nil
}

func (s *Store) ListJobs(ctx context.Context, f domain.JobFilter) ([]*domain.Job, int, error) {
	where, args := []string{"1 = 1"}, []any{}
	if len(f.States) > 0 {
		marks := make([]string, len(f.States))
		for i, st := range f.States {
			marks[i] = "?"
			args = append(args, int(st))
		}
		where = append(where, "state IN ("+strings.Join(marks, ", ")+")")
	}
	if f.Owner != "" {
		where = append(where, "owner = ?")
		args = append(args, f.Owner)
	}
	if rs := f.ReadScope; rs != nil {
		var any []string
		if rs.SubmittedBy != "" {
			any = append(any, "submitted_by = ?")
			args = append(args, rs.SubmittedBy)
		}
		if len(rs.HiveProjectIDs) > 0 {
			marks := make([]string, len(rs.HiveProjectIDs))
			for i, id := range rs.HiveProjectIDs {
				marks[i] = "?"
				args = append(args, id)
			}
			any = append(any, "(hive_project_id != '' AND hive_project_id IN ("+strings.Join(marks, ", ")+"))")
		}
		if len(any) == 0 {
			any = append(any, "0")
		}
		where = append(where, "("+strings.Join(any, " OR ")+")")
	}
	if f.Lane != "" {
		where = append(where, "lane = ?")
		args = append(args, f.Lane)
	}
	for _, l := range f.Labels {
		if l.HasValue {
			where = append(where, "EXISTS (SELECT 1 FROM job_labels l WHERE l.job_id = jobs.id AND l.key = ? AND l.value = ?)")
			args = append(args, l.Key, l.Value)
		} else {
			where = append(where, "EXISTS (SELECT 1 FROM job_labels l WHERE l.job_id = jobs.id AND l.key = ?)")
			args = append(args, l.Key)
		}
	}
	// rows whose id isolated storage also holds are ambiguous (a downgrade collision): never list them
	cond := strings.Join(where, " AND ") + notIsolated
	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM jobs WHERE "+cond, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count jobs: %w", err)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	// Active jobs first, then the queue in the order it will run, then the newest finished.
	rows, err := s.db.QueryContext(ctx, "SELECT "+jobColumns+" FROM jobs WHERE "+cond+`
		ORDER BY CASE WHEN state BETWEEN 1 AND 4 OR state = 8 THEN 0 WHEN state = 0 THEN 1 ELSE 2 END,
		         CASE WHEN state = 0 THEN -priority ELSE 0 END,
		         CASE WHEN state = 0 THEN position ELSE 0 END,
		         CASE WHEN state = 0 AND server_key = ? THEN 0 ELSE 1 END,
		         CASE WHEN state = 0 THEN submitted_at ELSE -COALESCE(finished_at, submitted_at) END, id
		LIMIT ? OFFSET ?`, append(args, f.InstalledKey, limit, f.Offset)...)
	if err != nil {
		return nil, 0, fmt.Errorf("list jobs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []*domain.Job{}
	for rows.Next() {
		j, err := scanJob(rows)
		if skippable(err) {
			continue
		}
		if err != nil {
			return nil, 0, fmt.Errorf("list jobs: %w", err)
		}
		out = append(out, j)
	}
	return out, total, rows.Err()
}

func (s *Store) UpdateJob(ctx context.Context, j *domain.Job) error {
	if err := s.guardLegacyID(ctx, "update job", j.ID); err != nil {
		return err
	}
	run, err := json.Marshal(j.Run)
	if err != nil {
		return fmt.Errorf("update job %s: %w", j.ID, err)
	}
	due := 0
	if j.Run.Build != nil && j.Run.Build.Collected {
		due = domain.JobEventBitArtifacts
	}
	res, err := s.db.ExecContext(ctx, "UPDATE jobs SET error = ?, started_at = ?, finished_at = ?, run = ?, event_due = event_due | ? WHERE id = ?",
		j.Error, nanos(j.StartedAt), nanos(j.FinishedAt), string(run), due, j.ID)
	if err != nil {
		return fmt.Errorf("update job %s: %w", j.ID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("update job %s: %w", j.ID, domain.ErrNotFound)
	}
	return nil
}

func (s *Store) SetPriority(ctx context.Context, id string, priority int) error {
	if err := s.guardLegacyID(ctx, "set priority of", id); err != nil {
		return err
	}
	// pending, or paused: the service lets a paused job through only when it waits for
	// its turn to resume
	res, err := s.db.ExecContext(ctx, "UPDATE jobs SET priority = ?, position = 0 WHERE id = ? AND state IN (?, ?)", priority, id, int(domain.JobPending), int(domain.JobPaused))
	if err != nil {
		return fmt.Errorf("set priority of %s: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	if _, err := s.JobState(ctx, id); err != nil {
		return err
	}
	return fmt.Errorf("set priority of %s: %w", id, domain.ErrNotPending)
}

func (s *Store) NextPending(ctx context.Context, lane, installedKey string) (*domain.Job, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+jobColumns+" FROM jobs WHERE state = ? AND lane = ?"+notIsolated+" ORDER BY "+queueOrder,
		int(domain.JobPending), lane, installedKey)
	if err != nil {
		return nil, fmt.Errorf("next pending job: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		j, err := scanJob(rows)
		if skippable(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("next pending job: %w", err)
		}
		return j, nil
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("next pending job: %w", err)
	}
	return nil, fmt.Errorf("next pending job: %w", domain.ErrNotFound)
}

func (s *Store) CountJobs(ctx context.Context) (map[domain.JobState]int, error) {
	return s.countJobs(ctx, "SELECT state, COUNT(*) FROM jobs GROUP BY state")
}

// CountJobsIn counts the jobs of one lane by state.
func (s *Store) CountJobsIn(ctx context.Context, lane string) (map[domain.JobState]int, error) {
	return s.countJobs(ctx, "SELECT state, COUNT(*) FROM jobs WHERE lane = ? GROUP BY state", lane)
}

func (s *Store) countJobs(ctx context.Context, query string, args ...any) (map[domain.JobState]int, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("count jobs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[domain.JobState]int{}
	for rows.Next() {
		var st, n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, fmt.Errorf("count jobs: %w", err)
		}
		out[domain.JobState(st)] = n
	}
	return out, rows.Err()
}

func (s *Store) JobState(ctx context.Context, id string) (domain.JobState, error) {
	if err := s.guardLegacyID(ctx, "state of job", id); err != nil {
		return 0, err
	}
	var st int
	err := s.db.QueryRowContext(ctx, "SELECT state FROM jobs WHERE id = ?", id).Scan(&st)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("state of job %s: %w", id, domain.ErrNotFound)
	}
	if err != nil {
		return 0, fmt.Errorf("state of job %s: %w", id, err)
	}
	return domain.JobState(st), nil
}

func (s *Store) SetJobState(ctx context.Context, id string, st domain.JobState) error {
	if err := s.guardLegacyID(ctx, "set state of job", id); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE jobs SET state = ?, event_due = event_due | ? WHERE id = ?", int(st), domain.JobEventBitsFor(st), id); err != nil {
		return fmt.Errorf("set state of job %s: %w", id, err)
	}
	return nil
}

func (s *Store) RequestCancel(ctx context.Context, id string) error {
	if err := s.guardLegacyID(ctx, "request cancel of", id); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE jobs SET cancel_requested = 1 WHERE id = ?", id); err != nil {
		return fmt.Errorf("request cancel of %s: %w", id, err)
	}
	return nil
}

func (s *Store) SaveSpan(ctx context.Context, sp domain.Span) (bool, error) {
	res, err := s.db.ExecContext(ctx, "INSERT OR IGNORE INTO spans (job_id, step, name, data, created_at) VALUES (?, ?, ?, ?, ?)",
		sp.JobID, sp.Step, sp.Name, string(sp.Data), time.Now().UnixNano())
	if err != nil {
		return false, fmt.Errorf("save span %s of %s: %w", sp.Name, sp.JobID, err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (s *Store) ListSpans(ctx context.Context, jobID string) ([]domain.Span, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT step, name, data FROM spans WHERE job_id = ? ORDER BY step, created_at, name", jobID)
	if err != nil {
		return nil, fmt.Errorf("list spans of %s: %w", jobID, err)
	}
	defer func() { _ = rows.Close() }()
	var out []domain.Span
	for rows.Next() {
		sp := domain.Span{JobID: jobID}
		var data string
		if err := rows.Scan(&sp.Step, &sp.Name, &data); err != nil {
			return nil, fmt.Errorf("list spans of %s: %w", jobID, err)
		}
		sp.Data = json.RawMessage(data)
		out = append(out, sp)
	}
	return out, rows.Err()
}

func (s *Store) GetSetting(ctx context.Context, key string) (string, bool, error) {
	var v string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM settings WHERE key = ?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("get setting %s: %w", key, err)
	}
	return v, true, nil
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", key, value)
	if err != nil {
		return fmt.Errorf("set setting %s: %w", key, err)
	}
	return nil
}

func (s *Store) DeleteSetting(ctx context.Context, key string) error {
	if _, err := s.db.ExecContext(ctx, "DELETE FROM settings WHERE key = ?", key); err != nil {
		return fmt.Errorf("delete setting %s: %w", key, err)
	}
	return nil
}

func (s *Store) ListPlacedBy(ctx context.Context, head string) ([]*domain.Job, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+jobColumns+" FROM jobs WHERE json_extract(spec, '$.placed_by.head') = ?"+notIsolated+" ORDER BY submitted_at ASC, id ASC", head)
	if err != nil {
		return nil, fmt.Errorf("placed jobs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []*domain.Job{}
	for rows.Next() {
		j, err := scanJob(rows)
		if skippable(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("placed jobs: %w", err)
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func (s *Store) PendingInOrder(ctx context.Context, lane, installedKey string) ([]*domain.Job, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+jobColumns+" FROM jobs WHERE state = ? AND lane = ?"+notIsolated+" ORDER BY "+queueOrder, int(domain.JobPending), lane, installedKey)
	if err != nil {
		return nil, fmt.Errorf("pending jobs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []*domain.Job{}
	for rows.Next() {
		j, err := scanJob(rows)
		if skippable(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("pending jobs: %w", err)
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func (s *Store) SetPositions(ctx context.Context, positions map[string]int) error {
	for id := range positions { // checked before the transaction: the store may hold one connection
		if err := s.guardLegacyID(ctx, "set position of", id); err != nil {
			return err
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("set positions: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	for id, pos := range positions {
		res, err := tx.ExecContext(ctx, "UPDATE jobs SET position = ? WHERE id = ? AND state IN (?, ?)", pos, id, int(domain.JobPending), int(domain.JobPaused))
		if err != nil {
			return fmt.Errorf("set position of %s: %w", id, err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("set position of %s: %w", id, domain.ErrNotPending)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("set positions: %w", err)
	}
	return nil
}

func (s *Store) CountAttempts(ctx context.Context, rootID string) (int, error) {
	if err := s.guardLegacyID(ctx, "count attempts of", rootID); err != nil {
		return 0, err
	}
	var n int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM jobs WHERE id = ? OR retry_of = ?", rootID, rootID).Scan(&n); err != nil {
		return 0, fmt.Errorf("count attempts of %s: %w", rootID, err)
	}
	return n, nil
}
