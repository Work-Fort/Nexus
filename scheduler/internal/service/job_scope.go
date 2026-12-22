package service

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// What a caller whose build:submit permission has a job_scope may do (README, "Limiting job
// permissions"). The checks are here, so REST and MCP share them.

// jobAccess is the caller's access to jobs and bundles. A call without a caller is the
// daemon's own, or comes from a daemon without authentication: nothing limits it.
func (s *Service) jobAccess(ctx context.Context) auth.JobAccess {
	var policy *auth.PolicyEngine
	p, ok := auth.PrincipalFromContext(ctx)
	if ok && s.authPolicy != nil {
		policy = s.authPolicy()
	}
	return policy.JobAccess(p)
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
func scopeDoc(a auth.JobAccess, raw []byte) ([]byte, error) {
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
func scopeSpec(a auth.JobAccess, spec *domain.JobSpec) error {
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
