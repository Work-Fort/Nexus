package service

import (
	"context"
	"errors"
	"log/slog"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Delegated job reads (POST /v1/delegated/jobs/{id}/{read,log,artifact}, Proto
// workfort/nexus/v1/delegated_job_read.proto): a trusted service reads one job for a viewer.
// The call is the read: AuthorizeDelegatedRead binds the viewer to the context, and the same
// reads as a direct GET then decide with the one evaluator (viewerMayRead) for that viewer.

type delegatedViewerKey struct{}

// SetOIDCIssuer sets the issuer of the people this daemon authenticates by OIDC: a delegated
// read for a person is accepted only with exactly this issuer ("" refuses every person).
func (s *Service) SetOIDCIssuer(issuer string) { s.oidcIssuer = issuer }

// delegatedViewer is the viewer bound to ctx by AuthorizeDelegatedRead.
func delegatedViewer(ctx context.Context) (jobViewer, bool) {
	v, ok := ctx.Value(delegatedViewerKey{}).(jobViewer)
	return v, ok
}

// AuthorizeDelegatedRead checks a delegated read of job pathID and returns the context to
// read it with, bound to the viewer. In order: the immediate caller's explicit
// job:delegated_read ("*" and node:admin don't imply it); the context (refused with a
// *domain.DelegatedRefusal); the stored job (not found for isolated jobs: they are not read
// here); what the viewer may read, by the stored project (refused as forbidden, telling
// nothing of the job); then the job-bound fields and the route's own. Both the caller and the
// viewer are logged, also when refused.
func (s *Service) AuthorizeDelegatedRead(ctx context.Context, route domain.DelegatedRoute, pathID string, c *domain.DelegatedReadContext,
	step string, tail int32, name string) (_ context.Context, err error) {
	caller, _ := rootdomain.CallerFromContext(ctx)
	defer func() {
		attrs := []any{"route", string(route), "job", pathID, "caller", CanonicalPrincipal(caller), "caller_subject", caller.Subject}
		if c != nil {
			attrs = append(attrs, "acting_kind", int(c.ActingKind), "actor_issuer", c.ActorIssuer, "actor_subject", c.ActorSubject,
				"work_item_id", c.WorkItemID, "instance_id", c.InstanceID)
		}
		if err != nil {
			slog.Warn("delegated job read refused", append(attrs, "reason", err.Error())...)
		} else {
			slog.Info("delegated job read", attrs...)
		}
	}()
	if s.authPolicy != nil {
		if p, ok := rootdomain.CallerFromContext(ctx); ok && !s.authPolicy().GrantsExplicit(p, domain.CapJobDelegatedRead) {
			return nil, forbidden("delegated job reads need %s, granted by name (\"*\" and node:admin don't imply it)", domain.CapJobDelegatedRead)
		}
	}
	if r := domain.CheckDelegatedContext(route, pathID, c); r != nil {
		return nil, r
	}
	if s.HasIsolatedJob(ctx, pathID) {
		return nil, domain.ErrNotFound
	}
	job, err := s.store.GetJob(ctx, pathID)
	if err != nil {
		return nil, err
	}
	v, err := s.delegatedViewerOf(ctx, c)
	if err != nil {
		return nil, err
	}
	if err := s.viewerMayRead(ctx, v, job); err != nil {
		return nil, denied()
	}
	if r := domain.CheckDelegatedJob(c, job); r != nil {
		return nil, r
	}
	if r := domain.CheckDelegatedExtras(route, step, tail, name); r != nil {
		return nil, r
	}
	return context.WithValue(ctx, delegatedViewerKey{}, v), nil
}

func denied() error {
	return forbidden("DELEGATION_DENIED: the viewer may not read this job")
}

// delegatedViewerOf is the viewer a context names. A person needs this daemon's exact OIDC
// issuer and reads as "oidc:<subject>"; an agent reads as its Hive agent ID (as a project
// Lead or by grants to it, never as a submitter: its credential isn't known here). Either
// must be usable in a fresh reading of Hive's directory (not quarantined, known).
func (s *Service) delegatedViewerOf(ctx context.Context, c *domain.DelegatedReadContext) (jobViewer, error) {
	var v jobViewer
	switch c.ActingKind {
	case domain.ActingHuman:
		if s.oidcIssuer == "" || c.ActorIssuer != s.oidcIssuer {
			return v, denied()
		}
		v.principal = rootdomain.Principal{AuthMethod: "oidc", Subject: c.ActorSubject}
		v.canonical = CanonicalPrincipal(v.principal)
	case domain.ActingAgent:
		v.principal = rootdomain.Principal{AuthMethod: "hive_agent", Subject: c.ActorSubject}
		v.agentID = c.ActorSubject
	default:
		return v, denied()
	}
	snap := s.directory(ctx)
	if snap == nil {
		return v, domain.ErrDirectoryUnavailable
	}
	if !v.usable(snap) || (c.ActingKind == domain.ActingAgent && !snap.ActiveAgents[v.agentID]) {
		return v, denied()
	}
	if s.authPolicy == nil || s.authPolicy().ReadsAllJobs(v.principal) {
		v.all = true
	}
	return v, nil
}

// DelegatedArtifactLink answers the artifact route for an authorized viewer: no signed-link
// delivery backend exists yet, so it is unavailable. Artifact bytes are never proxied here.
func (s *Service) DelegatedArtifactLink(ctx context.Context) error {
	if _, ok := delegatedViewer(ctx); !ok {
		return errors.New("delegated artifact link without an authorized viewer")
	}
	return domain.ErrArtifactLinkUnavailable
}
