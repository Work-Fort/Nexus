package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// What a caller whose build:submit permission has a job_scope may do (README, "Limiting job
// permissions"). The checks are here, so REST and MCP share them.

// jobAccess is the caller's access to jobs and bundles. A call without a caller is the
// daemon's own, or comes from a daemon without authentication: nothing limits it.
func (s *Service) jobAccess(ctx context.Context) domain.JobAccess {
	p, ok := rootdomain.PrincipalFromContext(ctx)
	if !ok || s.authPolicy == nil {
		return domain.Unlimited{}
	}
	return s.authPolicy().JobAccess(p)
}

func forbidden(format string, args ...any) error {
	return &domain.ForbiddenError{Reason: fmt.Sprintf(format, args...)}
}

// requireAllJobs refuses a caller that a job_scope limits.
func (s *Service) requireAllJobs(ctx context.Context, what string) error {
	if s.jobAccess(ctx).All() {
		return nil
	}
	return forbidden("your build:submit permission is limited by a job_scope, which does not allow you to %s", what)
}

// mayControl refuses a limited caller a job that is not its own build with a listed profile.
func (s *Service) mayControl(ctx context.Context, job *domain.Job) error {
	a := s.jobAccess(ctx)
	if a.All() || (!job.Spec.ClusterJob && a.Allows(job.Owner, job.Spec.BuildProfileName())) {
		return nil
	}
	return forbidden("your build:submit permission is limited by a job_scope to your own build jobs with these profiles: %s", a.Profiles())
}

// scopeDoc checks a limited caller's job document and returns it with the caller as its owner.
// The document is written anew from what was checked, so that nothing reads it differently,
// also not the member that a placed job's document is passed on to.
func scopeDoc(a domain.JobAccess, raw []byte) ([]byte, error) {
	if a.All() {
		return raw, nil
	}
	var doc, build map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) != nil || doc == nil {
		return raw, nil // the parse says what is wrong
	}
	if domain.IsClusterPlace(doc["place"]) {
		return nil, forbidden("your build:submit permission is limited by a job_scope, which does not allow jobs that need the whole cluster")
	}
	if _, ok := doc["build"]; !ok {
		return nil, forbidden("your build:submit permission is limited by a job_scope to build jobs with these profiles: %s", a.Profiles())
	}
	var profile string
	_ = json.Unmarshal(doc["build"], &build)
	_ = json.Unmarshal(build["profile"], &profile)
	if !a.AllowsProfile(profile) {
		return nil, forbidden("your build:submit permission is limited by a job_scope to build jobs with these profiles: %s", a.Profiles())
	}
	// The owner is the caller's identity, never the job text. A sink that takes a typed owner
	// gets the identity's typed form: "user:<subject>" for a person signed in by OIDC,
	// "agent:<subject>" for a certificate or other principal.
	want := a.Subject()
	var sink struct {
		Type string `json:"type"`
	}
	if v, ok := doc["output_sink"]; ok && json.Unmarshal(v, &sink) == nil && domain.OutputSinkNeedsTypedOwner(sink.Type) {
		want = a.TypedSubject()
	}
	if !domain.ValidOwner(want) {
		return nil, forbidden("your identity %q cannot own a job: an owner has only letters, digits, '.', '_' and '-', at most 48, or is %s", a.Subject(), domain.TypedOwnerRule)
	}
	if v, ok := doc["owner"]; ok {
		var owner string
		if json.Unmarshal(v, &owner) != nil || (owner != a.Subject() && owner != want) {
			return nil, forbidden("owner: your build:submit permission is limited by a job_scope, so your jobs belong to %q (leave owner out)", want)
		}
	}
	doc["owner"], _ = json.Marshal(want)
	doc["build"], _ = json.Marshal(build)
	return json.Marshal(doc)
}

// scopeSpec checks what the parse read of a limited caller's job.
func scopeSpec(a domain.JobAccess, spec *domain.JobSpec) error {
	switch {
	case a.All():
		return nil
	case spec.ClusterJob || !a.Allows(spec.Owner, spec.BuildProfileName()):
		return forbidden("your build:submit permission is limited by a job_scope to your own build jobs with these profiles: %s", a.Profiles())
	case spec.Priority > 0:
		return forbidden("priority: your build:submit permission is limited by a job_scope, so it must be 0 or lower")
	}
	return nil
}

// Who may read an ordinary job (its details, list entry, render, logs, files, engine log and
// artifacts): the authenticated identity that submitted it, and a caller that reads every job
// (node:admin or job:read_all). The free-form owner and build:submit grant no reads. Calls
// without an authenticated caller (the daemon's own, loopback, no authentication) and cluster
// peers read every job: a head forwards a client's job read only after it checked it here.

// jobReader is the identity the caller may read the jobs of, or all when it reads every job.
func (s *Service) jobReader(ctx context.Context) (identity string, all bool) {
	p, ok := rootdomain.CallerFromContext(ctx)
	if !ok || s.authPolicy == nil {
		return "", true
	}
	if isClusterPeer(p) || s.authPolicy().ReadsAllJobs(p) {
		return "", true
	}
	return p.Identity(), false
}

// isClusterPeer reports whether p is a node of the cluster by its mTLS node certificate.
func isClusterPeer(p rootdomain.Principal) bool {
	return p.AuthMethod == "mtls" && slices.Contains(p.Groups, rootdomain.GroupClusterPeers)
}

// submitterOf is the identity recorded as a job's submitter: the authenticated caller.
func submitterOf(ctx context.Context) string {
	if p, ok := rootdomain.CallerFromContext(ctx); ok {
		return p.Identity()
	}
	return ""
}

// mayRead refuses a caller the job unless it submitted it or reads every job. A job without a
// recorded submitter (one stored before it was recorded) is read by those who read every job.
func (s *Service) mayRead(ctx context.Context, job *domain.Job) error {
	identity, all := s.jobReader(ctx)
	if all || (identity != "" && job.SubmittedBy == identity) {
		return nil
	}
	return forbidden("you may read only the jobs you submitted (reading other jobs needs node:admin or job:read_all)")
}

// mayReadID is mayRead for a job known by its id. A caller who reads every job is not
// refused a job that does not exist here, so the read says what it always said.
func (s *Service) mayReadID(ctx context.Context, id string) error {
	if _, all := s.jobReader(ctx); all {
		return nil
	}
	job, err := s.store.GetJob(ctx, id)
	if err != nil {
		return err
	}
	return s.mayRead(ctx, job)
}

// MayReadJob is mayReadID for the HTTP layer (the cluster reads a head forwards to a member).
func (s *Service) MayReadJob(ctx context.Context, id string) error { return s.mayReadID(ctx, id) }

// ControlledDetail is the answer to a job control (cancel, pause, resume, priority, move,
// requeue) the caller was allowed: the job's detail when the caller may read it, else only
// its id, attempt and state. Controlling a job is not a right to read it.
func (s *Service) ControlledDetail(ctx context.Context, id string) (*JobDetail, error) {
	d, err := s.Get(ctx, id)
	var refused *domain.ForbiddenError
	if !errors.As(err, &refused) {
		return d, err
	}
	job, err := s.store.GetJob(ctx, id)
	if err != nil {
		return nil, err
	}
	return &JobDetail{Job: &domain.Job{ID: job.ID, Attempt: job.Attempt, RetryOf: job.RetryOf, State: job.State,
		CancelRequested: job.CancelRequested}, Spans: []domain.Span{}}, nil
}
