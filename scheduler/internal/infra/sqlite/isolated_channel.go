// SPDX-License-Identifier: Apache-2.0

package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

var _ domain.ChannelGrantStore = (*Store)(nil)

// CreateChannelGrant persists an active grant for a claimed (running) job's live sandbox
// generation. The caller checks the grant against its bootstrap ceiling first.
func (s *Store) CreateChannelGrant(ctx context.Context, g domain.ChannelGrant) error {
	models, err := json.Marshal(g.Models)
	if err != nil {
		return err
	}
	return s.immediate(ctx, func(c *sql.Conn) error {
		e, err := readExec(ctx, c, g.MemberJobID)
		if err != nil {
			return err
		}
		if err := e.requireRunning(g.MemberJobID); err != nil {
			return err
		}
		if e.cancel || g.SandboxGeneration == "" || e.gen != g.SandboxGeneration {
			return fmt.Errorf("isolated job %s: generation %q is not the live sandbox: %w",
				g.MemberJobID, g.SandboxGeneration, domain.ErrChannelRefused)
		}
		now := nowStamp()
		_, err = c.ExecContext(ctx, `INSERT INTO isolated_channel_grants (sandbox_generation, member_job_id,
		  attempt, endpoint_name, allowed_route, allowed_models, max_tokens, request_budget, token_budget,
		  max_concurrency, state, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)`,
			g.SandboxGeneration, g.MemberJobID, g.Attempt, g.Endpoint, g.Route, string(models), g.MaxTokens,
			g.RequestBudget, g.TokenBudget, g.MaxConcurrency, now, now)
		if err != nil {
			return fmt.Errorf("isolated job %s: grant: %w (%w)", g.MemberJobID, domain.ErrChannelRefused, err)
		}
		return nil
	})
}

func readGrant(ctx context.Context, c *sql.Conn, id, gen string, attempt int) (domain.ChannelGrant, error) {
	g := domain.ChannelGrant{SandboxGeneration: gen, MemberJobID: id, Attempt: attempt}
	var models, created, updated string
	err := c.QueryRowContext(ctx, `SELECT endpoint_name, allowed_route, allowed_models, max_tokens,
	  request_budget, token_budget, max_concurrency, requests_used, tokens_used, state, reason, created_at,
	  updated_at FROM isolated_channel_grants WHERE sandbox_generation = ? AND member_job_id = ? AND attempt = ?`,
		gen, id, attempt).Scan(&g.Endpoint, &g.Route, &models, &g.MaxTokens, &g.RequestBudget, &g.TokenBudget,
		&g.MaxConcurrency, &g.RequestsUsed, &g.TokensUsed, &g.State, &g.Reason, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return g, fmt.Errorf("isolated job %s generation %q: %w", id, gen, domain.ErrChannelGrantNotFound)
	}
	if err != nil {
		return g, err
	}
	if err := json.Unmarshal([]byte(models), &g.Models); err != nil {
		return g, err
	}
	g.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	g.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return g, nil
}

// checkGrant fails closed unless the grant is active, the job is still claimed and uncancelled
// on that exact generation and, when released is set, the release fence committed for it.
func checkGrant(ctx context.Context, c *sql.Conn, id, gen string, attempt int, released bool) (domain.ChannelGrant, error) {
	g, err := readGrant(ctx, c, id, gen, attempt)
	if err != nil {
		return g, err
	}
	if g.State != domain.ChannelGrantActive {
		return g, fmt.Errorf("isolated job %s generation %q: %w", id, gen, domain.ErrChannelGrantRevoked)
	}
	e, err := readExec(ctx, c, id)
	if err != nil {
		return g, err
	}
	if err := e.requireRunning(id); err != nil {
		return g, fmt.Errorf("%w: %w", domain.ErrChannelGrantRevoked, err)
	}
	if e.cancel || e.gen != gen {
		return g, fmt.Errorf("isolated job %s generation %q is not live: %w", id, gen, domain.ErrChannelGrantRevoked)
	}
	if released && (!e.released || e.releasedGen != gen) {
		return g, fmt.Errorf("isolated job %s generation %q: %w", id, gen, domain.ErrChannelNotReleased)
	}
	return g, nil
}

// CheckChannelGrant is the admission/start gate (released=false) and the per-connection and
// per-request gate (released=true).
func (s *Store) CheckChannelGrant(ctx context.Context, id, gen string, attempt int, released bool) (domain.ChannelGrant, error) {
	c, err := s.db.Conn(ctx)
	if err != nil {
		return domain.ChannelGrant{}, err
	}
	defer func() { _ = c.Close() }()
	return checkGrant(ctx, c, id, gen, attempt, released)
}

// ConsumeChannelGrant atomically charges one request and its declared token cap against the
// grant. Exhaustion revokes the grant durably and refuses.
func (s *Store) ConsumeChannelGrant(ctx context.Context, id, gen string, attempt, tokens int) error {
	var exhausted bool
	err := s.immediate(ctx, func(c *sql.Conn) error {
		g, err := checkGrant(ctx, c, id, gen, attempt, true)
		if err != nil {
			return err
		}
		if tokens <= 0 || tokens > g.MaxTokens {
			return fmt.Errorf("isolated job %s: %d tokens outside the per-request cap: %w", id, tokens, domain.ErrChannelRefused)
		}
		if g.RequestsUsed+1 > g.RequestBudget || g.TokensUsed+tokens > g.TokenBudget {
			exhausted = true
			_, err := c.ExecContext(ctx, `UPDATE isolated_channel_grants SET state = 'revoked', reason = 'exhausted',
			  updated_at = ? WHERE sandbox_generation = ? AND member_job_id = ? AND attempt = ?`, nowStamp(), gen, id, attempt)
			return err
		}
		_, err = c.ExecContext(ctx, `UPDATE isolated_channel_grants SET requests_used = requests_used + 1,
		  tokens_used = tokens_used + ?, updated_at = ? WHERE sandbox_generation = ? AND member_job_id = ?
		  AND attempt = ? AND state = 'active'`, tokens, nowStamp(), gen, id, attempt)
		return err
	})
	if err == nil && exhausted {
		return fmt.Errorf("isolated job %s generation %q: %w", id, gen, domain.ErrChannelBudgetExhausted)
	}
	return err
}

// RevokeChannelGrant durably revokes a grant (idempotent).
func (s *Store) RevokeChannelGrant(ctx context.Context, id, gen string, attempt int, reason string) error {
	return s.immediate(ctx, func(c *sql.Conn) error {
		if _, err := readGrant(ctx, c, id, gen, attempt); err != nil {
			return err
		}
		_, err := c.ExecContext(ctx, `UPDATE isolated_channel_grants SET state = 'revoked',
		  reason = CASE WHEN state = 'revoked' THEN reason ELSE ? END, updated_at = ?
		  WHERE sandbox_generation = ? AND member_job_id = ? AND attempt = ?`, reason, nowStamp(), gen, id, attempt)
		return err
	})
}
