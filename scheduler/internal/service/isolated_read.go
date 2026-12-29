package service

import (
	"context"
	"errors"
	"fmt"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// CanonicalPrincipal is p's identity with its namespace ("<auth method>:<identity>"), so names
// from different authentication methods never collide. Empty when p names no caller.
func CanonicalPrincipal(p rootdomain.Principal) string {
	if p.AuthMethod == "" || p.AuthMethod == "loopback" || p.IsClusterPeer() || p.IsDevicePeer() {
		return ""
	}
	id := p.Identity()
	if id == "" {
		return ""
	}
	if p.IsOIDC() {
		return id // already "oidc:<subject>"
	}
	return p.AuthMethod + ":" + id
}

// IsolatedJob returns the snapshot of an isolated job the caller may read, and whether the caller
// sees raw host details (node:admin, or the local unauthenticated or loopback daemon). Anyone else
// must be the job's recorded submitter; an empty submitter is readable by node:admin only. A
// cluster peer's certificate is never caller authority: it cannot carry the original caller.
// ErrNotFound when the id is not an isolated job.
func (s *Service) IsolatedJob(ctx context.Context, id string) (*domain.IsolatedJobSnapshot, bool, error) {
	r := s.isoReader
	if r == nil {
		return nil, false, fmt.Errorf("isolated job %s: %w", id, domain.ErrNotFound)
	}
	snap, err := r.IsolatedJobSnapshot(ctx, id)
	if err != nil {
		return nil, false, err
	}
	admin, err := s.isolatedReadAllowed(ctx, snap.SubmittedBy)
	if err != nil {
		return nil, false, err
	}
	return snap, admin, nil
}

func (s *Service) isolatedReadAllowed(ctx context.Context, submittedBy string) (bool, error) {
	p, ok := rootdomain.PrincipalFromContext(ctx)
	if !ok || s.authPolicy == nil || p.AuthMethod == "loopback" {
		return true, nil
	}
	if p.IsClusterPeer() || p.IsDevicePeer() {
		return false, forbidden("a cluster peer cannot read an isolated job on another caller's behalf")
	}
	if s.authPolicy().IsNodeAdmin(p) {
		return true, nil
	}
	if c := CanonicalPrincipal(p); submittedBy != "" && c != "" && c == submittedBy {
		return false, nil
	}
	return false, forbidden("an isolated job is readable only by node:admin or its submitter")
}

// HasIsolatedJob reports whether isolated storage holds id (whatever the caller may read). An
// unreadable store counts as holding it, so callers fail closed.
func (s *Service) HasIsolatedJob(ctx context.Context, id string) bool {
	if s == nil || s.isoReader == nil {
		return false
	}
	_, err := s.isoReader.IsolatedJobSnapshot(ctx, id)
	return !errors.Is(err, domain.ErrNotFound)
}
