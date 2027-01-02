// SPDX-License-Identifier: Apache-2.0
package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

var _ domain.CloudStepStore = (*Store)(nil)

// fenced runs fn in a write transaction that commits only while this store leads. Such
// transactions run beside each other: fn locks the rows it reads before it writes them.
func (s *Store) fenced(ctx context.Context, fn func(tx *sql.Tx, epoch int64) error) error {
	if s.lead == nil {
		return domain.ErrNotLeader
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.lead.fence(ctx, tx); err != nil {
		return err
	}
	if err := fn(tx, s.lead.epoch); err != nil {
		return err
	}
	return tx.Commit()
}

// noJob turns a missing job (a foreign key violation) into ErrNotFound.
func noJob(err error) error {
	if hasCode(err, "23503") {
		return domain.ErrNotFound
	}
	return err
}

const dispatchColumns = "task_key, job_id, step, attempt, provider, spec_digest, state, task_ref, outcome, created_ms, updated_ms"

func scanDispatch(row interface{ Scan(...any) error }) (domain.CloudDispatch, error) {
	var d domain.CloudDispatch
	var created, updated int64
	err := row.Scan(&d.TaskKey, &d.JobID, &d.Step, &d.Attempt, &d.Provider, &d.SpecDigest, &d.State, &d.TaskRef, &d.Outcome, &created, &updated)
	d.CreatedAt, d.UpdatedAt = time.UnixMilli(created).UTC(), time.UnixMilli(updated).UTC()
	return d, err
}

// RecordDispatch implements domain.CloudDispatchStore.
func (s *Store) RecordDispatch(ctx context.Context, d domain.CloudDispatch) (domain.CloudDispatch, bool, error) {
	key, created := domain.CloudTaskKey(d.JobID, d.Step, d.Attempt), false
	err := s.fenced(ctx, func(tx *sql.Tx, epoch int64) error {
		now := time.Now().UnixMilli()
		res, err := tx.ExecContext(ctx, `INSERT INTO cloud_dispatch_intents
			(task_key, job_id, step, attempt, provider, spec_digest, state, leadership_epoch, created_ms, updated_ms)
			VALUES ($1, $2, $3, $4, $5, $6, 'intended', $7, $8, $8) ON CONFLICT DO NOTHING`,
			key, d.JobID, d.Step, d.Attempt, d.Provider, d.SpecDigest, epoch, now)
		if err != nil {
			return noJob(err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		created = n == 1
		provider, digest := d.Provider, d.SpecDigest
		if d, err = scanDispatch(tx.QueryRowContext(ctx, "SELECT "+dispatchColumns+" FROM cloud_dispatch_intents WHERE task_key = $1", key)); err != nil {
			return err
		}
		if d.Provider != provider || d.SpecDigest != digest {
			return domain.ErrDispatchConflict
		}
		return nil
	})
	if err != nil {
		return domain.CloudDispatch{}, false, fmt.Errorf("record dispatch %s: %w", key, err)
	}
	return d, created, nil
}

// lockDispatch reads a dispatch and keeps it locked until the transaction ends.
func lockDispatch(ctx context.Context, tx *sql.Tx, key string) (domain.CloudDispatch, error) {
	d, err := scanDispatch(tx.QueryRowContext(ctx, "SELECT "+dispatchColumns+" FROM cloud_dispatch_intents WHERE task_key = $1 FOR UPDATE", key))
	if errors.Is(err, sql.ErrNoRows) {
		err = domain.ErrNotFound
	}
	return d, err
}

// ConfirmDispatch implements domain.CloudDispatchStore.
func (s *Store) ConfirmDispatch(ctx context.Context, taskKey, taskRef string) error {
	err := s.fenced(ctx, func(tx *sql.Tx, epoch int64) error {
		d, err := lockDispatch(ctx, tx, taskKey)
		switch {
		case err != nil:
			return err
		case taskRef == "":
			return errors.New("the provider's task id is empty")
		case d.TaskRef != "" && d.TaskRef != taskRef:
			return domain.ErrDispatchConflict
		case d.State == domain.DispatchEnded:
			return domain.ErrAlreadyFinished
		case d.State == domain.DispatchSubmitted:
			return nil
		}
		_, err = tx.ExecContext(ctx, `UPDATE cloud_dispatch_intents SET state = 'submitted', task_ref = $2, leadership_epoch = $3, updated_ms = $4
			WHERE task_key = $1`, taskKey, taskRef, epoch, time.Now().UnixMilli())
		return err
	})
	if err != nil {
		return fmt.Errorf("confirm dispatch %s: %w", taskKey, err)
	}
	return nil
}

// EndDispatch implements domain.CloudDispatchStore.
func (s *Store) EndDispatch(ctx context.Context, taskKey, outcome string) error {
	err := s.fenced(ctx, func(tx *sql.Tx, epoch int64) error {
		d, err := lockDispatch(ctx, tx, taskKey)
		if err != nil || d.State == domain.DispatchEnded {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE cloud_dispatch_intents SET state = 'ended', outcome = $2, leadership_epoch = $3, updated_ms = $4
			WHERE task_key = $1`, taskKey, cleanText(outcome), epoch, time.Now().UnixMilli())
		return err
	})
	if err != nil {
		return fmt.Errorf("end dispatch %s: %w", taskKey, err)
	}
	return nil
}

// OpenDispatches implements domain.CloudDispatchStore.
func (s *Store) OpenDispatches(ctx context.Context) ([]domain.CloudDispatch, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+dispatchColumns+" FROM cloud_dispatch_intents WHERE state <> 'ended' ORDER BY created_ms, task_key")
	if err != nil {
		return nil, fmt.Errorf("open dispatches: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []domain.CloudDispatch
	for rows.Next() {
		d, err := scanDispatch(rows)
		if err != nil {
			return nil, fmt.Errorf("open dispatches: %w", err)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// readStepLog reads how a step's log stands. lock: and keeps it locked for a write.
func readStepLog(ctx context.Context, tx *sql.Tx, jobID, step string, lock bool) (domain.StepLog, error) {
	q := `SELECT l.cursor, l.read_bytes, l.in_step, l.ended, l.in_trailing, l.saw_marker, l.partial, l.next_seq, l.bytes, l.segment_end,
		COALESCE((SELECT j.bytes FROM cloud_job_logs j WHERE j.job_id = l.job_id), 0)
		FROM cloud_step_logs l WHERE l.job_id = $1 AND l.step = $2`
	if lock {
		q += " FOR UPDATE OF l"
	}
	var l domain.StepLog
	st := &l.State
	err := tx.QueryRowContext(ctx, q, jobID, step).Scan(&st.Cursor, &st.ReadBytes, &st.InStep, &st.Ended, &st.Trailing, &st.SawMarker, &st.Partial,
		&l.NextSeq, &l.Bytes, &l.SegmentEnd, &l.JobBytes)
	if errors.Is(err, sql.ErrNoRows) {
		err = domain.ErrNotFound
	}
	return l, err
}

// AppendStepLog implements domain.StepLogStore.
func (s *Store) AppendStepLog(ctx context.Context, jobID, step string, seq int64, data []byte, st domain.StepLogState) (domain.StepLog, error) {
	var l domain.StepLog
	err := s.fenced(ctx, func(tx *sql.Tx, epoch int64) error {
		now := time.Now().UnixMilli()
		if seq == 0 { // maybe a new log
			if _, err := tx.ExecContext(ctx, `INSERT INTO cloud_step_logs (job_id, step, leadership_epoch, updated_ms) VALUES ($1, $2, $3, $4)
				ON CONFLICT DO NOTHING`, jobID, step, epoch, now); err != nil {
				return noJob(err)
			}
		}
		var err error
		if l, err = readStepLog(ctx, tx, jobID, step, true); err != nil {
			return err
		}
		if seq != l.NextSeq {
			return fmt.Errorf("chunk %d, next is %d: %w", seq, l.NextSeq, domain.ErrStepLogConflict)
		}
		if n := int64(len(data)); n > 0 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO cloud_step_log_chunks (job_id, step, seq, start_offset, end_offset, data, created_ms)
				VALUES ($1, $2, $3, $4, $5, $6, $7)`, jobID, step, seq, l.Bytes, l.Bytes+n, data, now); err != nil {
				return err
			}
			if err := tx.QueryRowContext(ctx, `INSERT INTO cloud_job_logs (job_id, bytes) VALUES ($1, $2)
				ON CONFLICT (job_id) DO UPDATE SET bytes = cloud_job_logs.bytes + excluded.bytes RETURNING bytes`, jobID, n).Scan(&l.JobBytes); err != nil {
				return err
			}
			l.NextSeq, l.Bytes = l.NextSeq+1, l.Bytes+n
		}
		l.State = st
		partial := st.Partial
		if partial == nil {
			partial = []byte{}
		}
		_, err = tx.ExecContext(ctx, `UPDATE cloud_step_logs SET cursor = $3, read_bytes = $4, in_step = $5, ended = $6, in_trailing = $7, saw_marker = $8,
			partial = $9, next_seq = $10, bytes = $11, leadership_epoch = $12, updated_ms = $13 WHERE job_id = $1 AND step = $2`,
			jobID, step, st.Cursor, st.ReadBytes, st.InStep, st.Ended, st.Trailing, st.SawMarker, partial, l.NextSeq, l.Bytes, epoch, now)
		return err
	})
	if err != nil {
		return domain.StepLog{}, fmt.Errorf("append to the log of %s/%s: %w", jobID, step, err)
	}
	return l, nil
}

// view runs fn on one consistent view of the database.
func (s *Store) view(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	return fn(tx)
}

// StepLog implements domain.StepLogStore.
func (s *Store) StepLog(ctx context.Context, jobID, step string) (domain.StepLog, error) {
	var l domain.StepLog
	err := s.view(ctx, func(tx *sql.Tx) (err error) {
		l, err = readStepLog(ctx, tx, jobID, step, false)
		return err
	})
	if err != nil {
		return domain.StepLog{}, fmt.Errorf("log of %s/%s: %w", jobID, step, err)
	}
	return l, nil
}

// ReadStepLog implements domain.StepLogStore.
func (s *Store) ReadStepLog(ctx context.Context, jobID, step string, offset, maxBytes int64) (domain.StepLogRead, error) {
	var r domain.StepLogRead
	err := s.view(ctx, func(tx *sql.Tx) (err error) {
		if r.Log, err = readStepLog(ctx, tx, jobID, step, false); err != nil {
			return err
		}
		segs, err := tx.QueryContext(ctx, `SELECT start_offset, end_offset, object_key, sha256 FROM cloud_step_log_segments
			WHERE job_id = $1 AND step = $2 AND end_offset > $3 ORDER BY start_offset`, jobID, step, offset)
		if err != nil {
			return err
		}
		defer func() { _ = segs.Close() }()
		for segs.Next() {
			var g domain.StepLogSegment
			if err := segs.Scan(&g.Start, &g.End, &g.ObjectKey, &g.SHA256); err != nil {
				return err
			}
			r.Segments = append(r.Segments, g)
		}
		if err := segs.Err(); err != nil {
			return err
		}
		// the chunks whose bytes before them, counted from the first one, are under maxBytes
		chunks, err := tx.QueryContext(ctx, `SELECT seq, start_offset, data FROM cloud_step_log_chunks
			WHERE job_id = $1 AND step = $2 AND end_offset > $3 AND (start_offset < GREATEST($3, $4) + $5
			  OR seq = (SELECT MIN(seq) FROM cloud_step_log_chunks WHERE job_id = $1 AND step = $2 AND end_offset > $3))
			ORDER BY seq`, jobID, step, offset, r.Log.SegmentEnd, maxBytes)
		if err != nil {
			return err
		}
		defer func() { _ = chunks.Close() }()
		for chunks.Next() {
			var c domain.StepLogChunk
			if err := chunks.Scan(&c.Seq, &c.Start, &c.Data); err != nil {
				return err
			}
			r.Chunks = append(r.Chunks, c)
		}
		return chunks.Err()
	})
	if err != nil {
		return domain.StepLogRead{}, fmt.Errorf("read the log of %s/%s: %w", jobID, step, err)
	}
	return r, nil
}

// CommitStepLogSegment implements domain.StepLogStore.
func (s *Store) CommitStepLogSegment(ctx context.Context, jobID, step string, seg domain.StepLogSegment) error {
	err := s.fenced(ctx, func(tx *sql.Tx, epoch int64) error {
		if seg.ObjectKey == "" || seg.Start < 0 || seg.End <= seg.Start {
			return fmt.Errorf("segment [%d, %d) %q is not valid", seg.Start, seg.End, seg.ObjectKey)
		}
		l, err := readStepLog(ctx, tx, jobID, step, true)
		if err != nil {
			return err
		}
		if seg.Start < l.SegmentEnd { // committed before, by this call or another
			var same bool
			err := tx.QueryRowContext(ctx, `SELECT end_offset = $4 AND object_key = $5 AND sha256 = $6 FROM cloud_step_log_segments
				WHERE job_id = $1 AND step = $2 AND start_offset = $3`, jobID, step, seg.Start, seg.End, seg.ObjectKey, seg.SHA256).Scan(&same)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if !same {
				return fmt.Errorf("the log is in segments up to %d: %w", l.SegmentEnd, domain.ErrStepLogConflict)
			}
			return nil
		}
		if seg.Start != l.SegmentEnd {
			return fmt.Errorf("the segment starts at %d, the last one ended at %d: %w", seg.Start, l.SegmentEnd, domain.ErrStepLogConflict)
		}
		// what is about to be deleted is exactly what the segment holds
		var end int64
		var digest string
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(end_offset), 0), encode(sha256(COALESCE(string_agg(data, ''::bytea ORDER BY seq), ''::bytea)), 'hex')
			FROM cloud_step_log_chunks WHERE job_id = $1 AND step = $2 AND end_offset <= $3`, jobID, step, seg.End).Scan(&end, &digest); err != nil {
			return err
		}
		if end != seg.End {
			return fmt.Errorf("no chunk ends at %d: %w", seg.End, domain.ErrStepLogConflict)
		}
		if digest != seg.SHA256 {
			return fmt.Errorf("the segment's digest is not that of the stored log: %w", domain.ErrStepLogConflict)
		}
		now := time.Now().UnixMilli()
		if _, err := tx.ExecContext(ctx, `INSERT INTO cloud_step_log_segments (job_id, step, start_offset, end_offset, object_key, sha256, leadership_epoch, created_ms)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, jobID, step, seg.Start, seg.End, seg.ObjectKey, seg.SHA256, epoch, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE cloud_step_logs SET segment_end = $3, leadership_epoch = $4, updated_ms = $5 WHERE job_id = $1 AND step = $2`,
			jobID, step, seg.End, epoch, now); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM cloud_step_log_chunks WHERE job_id = $1 AND step = $2 AND end_offset <= $3", jobID, step, seg.End)
		return err
	})
	if err != nil {
		return fmt.Errorf("commit a log segment of %s/%s: %w", jobID, step, err)
	}
	return nil
}

// AddStepObjects implements domain.StepObjectStore.
func (s *Store) AddStepObjects(ctx context.Context, jobID string, objects []domain.StepObject) error {
	err := s.fenced(ctx, func(tx *sql.Tx, epoch int64) error {
		now := time.Now().UnixMilli()
		for _, o := range objects {
			if _, err := tx.ExecContext(ctx, `INSERT INTO cloud_step_objects (job_id, step, kind, name, object_key, start_offset, size, sha256, leadership_epoch, created_ms)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT DO NOTHING`,
				jobID, o.Step, o.Kind, o.Name, o.ObjectKey, o.Offset, o.Size, o.SHA256, epoch, now); err != nil {
				return noJob(err)
			}
			var same bool
			if err := tx.QueryRowContext(ctx, `SELECT object_key = $5 AND start_offset = $6 AND size = $7 AND sha256 = $8 FROM cloud_step_objects
				WHERE job_id = $1 AND step = $2 AND kind = $3 AND name = $4`,
				jobID, o.Step, o.Kind, o.Name, o.ObjectKey, o.Offset, o.Size, o.SHA256).Scan(&same); err != nil {
				return err
			}
			if !same {
				return fmt.Errorf("%s %s of step %s: %w", o.Kind, o.Name, o.Step, domain.ErrStepObjectConflict)
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("record objects of %s: %w", jobID, err)
	}
	return nil
}

// StepObjects implements domain.StepObjectStore.
func (s *Store) StepObjects(ctx context.Context, jobID string) ([]domain.StepObject, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT step, kind, name, object_key, start_offset, size, sha256, created_ms FROM cloud_step_objects
		WHERE job_id = $1 ORDER BY step, kind, name`, jobID)
	if err != nil {
		return nil, fmt.Errorf("objects of %s: %w", jobID, err)
	}
	defer func() { _ = rows.Close() }()
	var out []domain.StepObject
	for rows.Next() {
		var o domain.StepObject
		var created int64
		if err := rows.Scan(&o.Step, &o.Kind, &o.Name, &o.ObjectKey, &o.Offset, &o.Size, &o.SHA256, &created); err != nil {
			return nil, fmt.Errorf("objects of %s: %w", jobID, err)
		}
		o.CreatedAt = time.UnixMilli(created).UTC()
		out = append(out, o)
	}
	return out, rows.Err()
}
