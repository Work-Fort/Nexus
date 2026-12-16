// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

const webhookColumns = "id, url, secret, label_filter, events, created_at, disabled, disabled_reason, owner"

func scanWebhook(row scanner) (domain.WebhookSubscription, error) {
	var w domain.WebhookSubscription
	var filter, events string
	var created int64
	var disabled int
	if err := row.Scan(&w.ID, &w.URL, &w.Secret, &filter, &events, &created, &disabled, &w.DisabledReason, &w.Owner); err != nil {
		return w, err
	}
	w.CreatedAt, w.Disabled = time.Unix(0, created).UTC(), disabled != 0
	if err := json.Unmarshal([]byte(filter), &w.LabelFilter); err != nil {
		return w, fmt.Errorf("stored label filter of %s: %w", w.ID, err)
	}
	if err := json.Unmarshal([]byte(events), &w.Events); err != nil {
		return w, fmt.Errorf("stored events of %s: %w", w.ID, err)
	}
	if w.LabelFilter == nil {
		w.LabelFilter = []domain.LabelSelector{}
	}
	if w.Events == nil {
		w.Events = []string{}
	}
	return w, nil
}

func (s *Store) CreateWebhook(ctx context.Context, w domain.WebhookSubscription) error {
	if w.LabelFilter == nil {
		w.LabelFilter = []domain.LabelSelector{}
	}
	if w.Events == nil {
		w.Events = []string{}
	}
	filter, _ := json.Marshal(w.LabelFilter)
	events, _ := json.Marshal(w.Events)
	_, err := s.db.ExecContext(ctx, "INSERT INTO webhook_subscriptions ("+webhookColumns+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
		w.ID, w.URL, w.Secret, string(filter), string(events), w.CreatedAt.UnixNano(), boolInt(w.Disabled), w.DisabledReason, w.Owner)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") || strings.Contains(err.Error(), "PRIMARY KEY") {
			return fmt.Errorf("create webhook %s: %w", w.ID, domain.ErrAlreadyExists)
		}
		return fmt.Errorf("create webhook %s: %w", w.ID, err)
	}
	return nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *Store) ListWebhooks(ctx context.Context) ([]domain.WebhookSubscription, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+webhookColumns+" FROM webhook_subscriptions ORDER BY created_at, id")
	if err != nil {
		return nil, fmt.Errorf("list webhooks: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []domain.WebhookSubscription{}
	for rows.Next() {
		w, err := scanWebhook(rows)
		if err != nil {
			return nil, fmt.Errorf("list webhooks: %w", err)
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (s *Store) GetWebhook(ctx context.Context, id string) (domain.WebhookSubscription, error) {
	w, err := scanWebhook(s.db.QueryRowContext(ctx, "SELECT "+webhookColumns+" FROM webhook_subscriptions WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return w, fmt.Errorf("webhook %s: %w", id, domain.ErrNotFound)
	}
	if err != nil {
		return w, fmt.Errorf("webhook %s: %w", id, err)
	}
	return w, nil
}

func (s *Store) DeleteWebhook(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM webhook_subscriptions WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("delete webhook %s: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("webhook %s: %w", id, domain.ErrNotFound)
	}
	return nil
}

func (s *Store) DisableWebhook(ctx context.Context, id, reason string) error {
	res, err := s.db.ExecContext(ctx, "UPDATE webhook_subscriptions SET disabled = 1, disabled_reason = ? WHERE id = ?", reason, id)
	if err != nil {
		return fmt.Errorf("disable webhook %s: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("webhook %s: %w", id, domain.ErrNotFound)
	}
	return nil
}

// AppendWebhookEvent stores an event for an enabled subscription under its next sequence
// number, and calls enqueue in the same transaction (the delivery queue lives in this
// database too), so an event is never stored without its delivery queued. ErrNotFound when
// the subscription is gone or disabled.
func (s *Store) AppendWebhookEvent(ctx context.Context, subID, typ string, body []byte, at time.Time, enqueue func(*sql.Tx, domain.WebhookEventRecord) error) (domain.WebhookEventRecord, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.WebhookEventRecord{}, fmt.Errorf("queue webhook event: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var seq int64
	err = tx.QueryRowContext(ctx, "UPDATE webhook_subscriptions SET last_seq = last_seq + 1 WHERE id = ? AND disabled = 0 RETURNING last_seq", subID).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.WebhookEventRecord{}, fmt.Errorf("webhook %s: %w", subID, domain.ErrNotFound)
	}
	if err != nil {
		return domain.WebhookEventRecord{}, fmt.Errorf("queue webhook event: %w", err)
	}
	rec := domain.WebhookEventRecord{SubscriptionID: subID, Seq: seq, WebhookID: domain.WebhookEventID(subID, seq), Type: typ, Body: body,
		CreatedAt: at.UTC(), Status: domain.WebhookPending}
	if _, err := tx.ExecContext(ctx, "INSERT INTO webhook_events (subscription_id, seq, webhook_id, type, body, created_at, status) VALUES (?, ?, ?, ?, ?, ?, ?)",
		subID, seq, rec.WebhookID, typ, body, rec.CreatedAt.UnixNano(), rec.Status); err != nil {
		return domain.WebhookEventRecord{}, fmt.Errorf("queue webhook event: %w", err)
	}
	if enqueue != nil {
		if err := enqueue(tx, rec); err != nil {
			return domain.WebhookEventRecord{}, fmt.Errorf("queue webhook delivery: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return domain.WebhookEventRecord{}, fmt.Errorf("queue webhook event: %w", err)
	}
	return rec, nil
}

const webhookEventColumns = "subscription_id, seq, webhook_id, type, body, created_at, status, attempts"

func scanWebhookEvent(row scanner) (domain.WebhookEventRecord, error) {
	var e domain.WebhookEventRecord
	var created int64
	if err := row.Scan(&e.SubscriptionID, &e.Seq, &e.WebhookID, &e.Type, &e.Body, &created, &e.Status, &e.Attempts); err != nil {
		return e, err
	}
	e.CreatedAt = time.Unix(0, created).UTC()
	return e, nil
}

func (s *Store) GetWebhookEvent(ctx context.Context, subID string, seq int64) (domain.WebhookEventRecord, error) {
	e, err := scanWebhookEvent(s.db.QueryRowContext(ctx, "SELECT "+webhookEventColumns+" FROM webhook_events WHERE subscription_id = ? AND seq = ?", subID, seq))
	if errors.Is(err, sql.ErrNoRows) {
		return e, fmt.Errorf("webhook event %s/%d: %w", subID, seq, domain.ErrNotFound)
	}
	if err != nil {
		return e, fmt.Errorf("webhook event %s/%d: %w", subID, seq, err)
	}
	return e, nil
}

func (s *Store) WebhookEventsAfter(ctx context.Context, subID string, after, upto int64, limit int) ([]domain.WebhookEventRecord, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, "SELECT "+webhookEventColumns+" FROM webhook_events WHERE subscription_id = ? AND seq > ? AND seq <= ? ORDER BY seq LIMIT ?",
		subID, after, upto, limit)
	if err != nil {
		return nil, fmt.Errorf("webhook events of %s: %w", subID, err)
	}
	defer func() { _ = rows.Close() }()
	var out []domain.WebhookEventRecord
	for rows.Next() {
		e, err := scanWebhookEvent(rows)
		if err != nil {
			return nil, fmt.Errorf("webhook events of %s: %w", subID, err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) LastWebhookSeq(ctx context.Context, subID string) (int64, error) {
	var seq int64
	err := s.db.QueryRowContext(ctx, "SELECT last_seq FROM webhook_subscriptions WHERE id = ?", subID).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("webhook %s: %w", subID, domain.ErrNotFound)
	}
	return seq, err
}

func (s *Store) MarkWebhookEvent(ctx context.Context, subID string, seq int64, status string, at time.Time) error {
	var delivered any
	if status == domain.WebhookDelivered {
		delivered = at.UnixNano()
	}
	_, err := s.db.ExecContext(ctx, "UPDATE webhook_events SET status = ?, attempts = attempts + 1, delivered_at = COALESCE(?, delivered_at) WHERE subscription_id = ? AND seq = ?",
		status, delivered, subID, seq)
	if err != nil {
		return fmt.Errorf("mark webhook event %s/%d: %w", subID, seq, err)
	}
	return nil
}

func (s *Store) AddWebhookDelivery(ctx context.Context, subID string, seq int64, d domain.WebhookDelivery) error {
	var next any
	if d.NextRetryAt != nil {
		next = d.NextRetryAt.UnixNano()
	}
	_, err := s.db.ExecContext(ctx, "INSERT INTO webhook_deliveries (subscription_id, seq, webhook_id, type, attempted_at, status_code, error, next_retry_at, replay) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
		subID, seq, d.WebhookID, d.Type, d.AttemptedAt.UnixNano(), d.StatusCode, d.Error, next, boolInt(d.Replay))
	if err != nil {
		return fmt.Errorf("record webhook delivery %s/%d: %w", subID, seq, err)
	}
	return nil
}

func (s *Store) WebhookDeliveries(ctx context.Context, subID string, limit int) ([]domain.WebhookDelivery, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, "SELECT webhook_id, type, attempted_at, status_code, error, next_retry_at, replay FROM webhook_deliveries WHERE subscription_id = ? ORDER BY id DESC LIMIT ?", subID, limit)
	if err != nil {
		return nil, fmt.Errorf("webhook deliveries of %s: %w", subID, err)
	}
	defer func() { _ = rows.Close() }()
	out := []domain.WebhookDelivery{}
	for rows.Next() {
		var d domain.WebhookDelivery
		var at int64
		var next sql.NullInt64
		var replay int
		if err := rows.Scan(&d.WebhookID, &d.Type, &at, &d.StatusCode, &d.Error, &next, &replay); err != nil {
			return nil, fmt.Errorf("webhook deliveries of %s: %w", subID, err)
		}
		d.AttemptedAt, d.Replay = time.Unix(0, at).UTC(), replay != 0
		if next.Valid {
			t := time.Unix(0, next.Int64).UTC()
			d.NextRetryAt = &t
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) PruneWebhookEvents(ctx context.Context, before time.Time) (int, error) {
	res, err := s.db.ExecContext(ctx, "DELETE FROM webhook_events WHERE status != ? AND created_at < ?", domain.WebhookPending, before.UnixNano())
	if err != nil {
		return 0, fmt.Errorf("prune webhook events: %w", err)
	}
	n, _ := res.RowsAffected()
	if _, err := s.db.ExecContext(ctx, "DELETE FROM webhook_deliveries WHERE attempted_at < ?", before.UnixNano()); err != nil {
		return int(n), fmt.Errorf("prune webhook deliveries: %w", err)
	}
	return int(n), nil
}

var _ domain.JobEventLedger = (*Store)(nil)

// MarkJobEventsQueued records that the lifecycle events of bits were queued for job id (only
// the due ones: a bit that is not due is left for its state change to set).
func (s *Store) MarkJobEventsQueued(ctx context.Context, id string, bits int) error {
	if _, err := s.db.ExecContext(ctx, "UPDATE jobs SET event_queued = event_queued | (? & event_due) WHERE id = ?", bits, id); err != nil {
		return fmt.Errorf("mark events of job %s: %w", id, err)
	}
	return nil
}

// JobsOwingEvents returns up to limit jobs with due lifecycle events not yet queued, in the
// order they were submitted.
func (s *Store) JobsOwingEvents(ctx context.Context, limit int) ([]domain.JobEventsOwed, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+jobColumns+", event_due, event_queued FROM jobs WHERE event_due <> event_queued AND (event_due & ~event_queued) <> 0 ORDER BY submitted_at, id LIMIT ?", limit)
	if err != nil {
		return nil, fmt.Errorf("jobs owing events: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []domain.JobEventsOwed
	for rows.Next() {
		var o domain.JobEventsOwed
		job, err := scanJob(jobWithMarks{rows, &o})
		if err != nil {
			return nil, fmt.Errorf("jobs owing events: %w", err)
		}
		o.Job = job
		out = append(out, o)
	}
	return out, rows.Err()
}

// jobWithMarks scans a job row followed by its event_due and event_queued columns.
type jobWithMarks struct {
	rows *sql.Rows
	o    *domain.JobEventsOwed
}

func (j jobWithMarks) Scan(dest ...any) error {
	return j.rows.Scan(append(dest, &j.o.Due, &j.o.Queued)...)
}
