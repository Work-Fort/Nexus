package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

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
// artifacts) — read only, never cancel, requeue or other control (README, "Who reads a job"):
//
//  1. the authenticated identity that submitted it (CanonicalPrincipal, recorded at submit);
//  2. a caller that reads every job: node:admin or job:read_all;
//  3. for a job bound to a Hive project: a Lead of that project now, a holder of
//     job:read:project:<project>, or a holder of job:read:team:<team> for the team that owns
//     the project now. Leads and owning teams come from a fresh reading of Hive's team
//     directory; when it can't be read these paths refuse. Quarantined principals get none.
//
// The free-form owner, labels, principal and build:submit grant no reads. A job without a
// recorded submitter or project (one stored before they were recorded) is read by admins
// only. Calls without an authenticated caller (the daemon's own, loopback, no
// authentication) and cluster peers read every job: a head forwards a client's job read only
// after it checked it here.

// jobViewer is who reads: the caller of a direct read, or the viewer of a delegated one.
type jobViewer struct {
	all       bool                 // reads every job (subject to the quarantine check when checked)
	trusted   bool                 // the daemon's own, loopback, a cluster peer or no authentication: no directory check
	admin     bool                 // node:admin: reads every job also when the directory can't be read
	principal rootdomain.Principal // for scoped grants
	canonical string               // matches a job's submitted_by ("" matches none)
	agentID   string               // Hive agent ID, matched against project Leads ("" none)
}

// viewerOf is the caller of a direct read as a viewer.
func (s *Service) viewerOf(ctx context.Context) jobViewer {
	if pin, ok := delegatedPinOf(ctx); ok {
		return pin.v
	}
	p, ok := rootdomain.CallerFromContext(ctx)
	if !ok || s.authPolicy == nil || isClusterPeer(p) || p.AuthMethod == "loopback" {
		return jobViewer{all: true, trusted: true}
	}
	v := jobViewer{principal: p, canonical: CanonicalPrincipal(p)}
	if !p.IsOIDC() && !p.IsClusterPeer() && !p.IsDevicePeer() {
		v.agentID = strings.TrimSpace(p.Subject)
	}
	pol := s.authPolicy()
	if pol.ReadsAllJobs(p) {
		v.all = true
		v.admin = pol.GrantsAnyCapability(p, capNodeAdmin)
	}
	return v
}

// isClusterPeer reports whether p is a node of the cluster by its mTLS node certificate.
func isClusterPeer(p rootdomain.Principal) bool {
	return p.AuthMethod == "mtls" && slices.Contains(p.Groups, rootdomain.GroupClusterPeers)
}

// submitterOf is the identity recorded as a job's submitter: the authenticated caller.
func submitterOf(ctx context.Context) string {
	if p, ok := rootdomain.CallerFromContext(ctx); ok {
		return CanonicalPrincipal(p)
	}
	return ""
}

// grantedScopes lists the values of v's explicit scoped grants with prefix.
func (s *Service) grantedScopes(v jobViewer, prefix string) []string {
	if s.authPolicy == nil {
		return nil
	}
	var out []string
	for _, c := range s.authPolicy().ExplicitWithPrefix(v.principal, prefix) {
		if rest := strings.TrimPrefix(c, prefix); rest != "" {
			out = append(out, rest)
		}
	}
	return out
}

// quarantined reports whether the directory marks v unusable (quarantined or unavailable).
func (v jobViewer) quarantined(snap *domain.DirectorySnapshot) bool {
	return snap != nil && ((v.canonical != "" && snap.Unusable[v.canonical]) || (v.agentID != "" && snap.Unusable[v.agentID]))
}

// usable reports whether the directory leaves v's oversight usable (read, not quarantined).
func (v jobViewer) usable(snap *domain.DirectorySnapshot) bool {
	return snap != nil && !v.quarantined(snap)
}

// directory reads Hive's team directory fresh, or nil when there is none or it can't be read.
// A delegated read uses the one reading it was authorized with.
func (s *Service) directory(ctx context.Context) *domain.DirectorySnapshot {
	if pin, ok := delegatedPinOf(ctx); ok {
		return pin.snap
	}
	if s.projectDir == nil {
		return nil
	}
	snap, err := s.projectDir.Snapshot(ctx)
	if err != nil {
		return nil
	}
	return snap
}

// gate is the check every grant path of an authenticated viewer passes first, given the
// directory reading snap: with a directory configured, a quarantined viewer reads nothing,
// and a viewer that reads every job by job:read_all (not node:admin) reads nothing when
// the directory can't be read. ok false: refuse.
func (s *Service) gate(v jobViewer, snap *domain.DirectorySnapshot) bool {
	if v.trusted || s.projectDir == nil {
		return true
	}
	if v.quarantined(snap) {
		return false
	}
	return snap != nil || !v.all || v.admin
}

// projectReadable reports whether v oversees project id (rule 3), given a fresh snapshot.
// Without a usable snapshot no oversight path applies: each needs the quarantine check.
func (s *Service) projectReadable(v jobViewer, id string, snap *domain.DirectorySnapshot) bool {
	if id == "" || !v.usable(snap) {
		return false
	}
	proj, ok := snap.Projects[id]
	if !ok {
		return false
	}
	if v.agentID != "" && snap.ActiveAgents[v.agentID] && slices.Contains(proj.LeadAgentIDs, v.agentID) {
		return true
	}
	if slices.Contains(s.grantedScopes(v, domain.CapJobReadProjectPrefix), id) {
		return true
	}
	for _, team := range s.grantedScopes(v, domain.CapJobReadTeamPrefix) {
		if (proj.TeamID != "" && team == proj.TeamID) || (proj.TeamSlug != "" && team == proj.TeamSlug) {
			return true
		}
	}
	return false
}

// viewerMayRead is the one decision for direct and delegated reads of job by v. A delegated
// read also refuses a job that moved to another attempt since it was authorized.
func (s *Service) viewerMayRead(ctx context.Context, v jobViewer, job *domain.Job) error {
	if pin, ok := delegatedPinOf(ctx); ok && job.ID == pin.jobID && job.Attempt != pin.attempt {
		return &domain.DelegatedRefusal{Field: "attempt", Reason: "the job moved to another attempt while it was read"}
	}
	if v.trusted {
		return nil
	}
	var snap *domain.DirectorySnapshot
	if s.projectDir != nil {
		snap = s.directory(ctx)
	}
	if !s.gate(v, snap) {
		return forbidden("you may read only the jobs you submitted or oversee, and Hive's directory does not clear you now")
	}
	if v.all || (v.canonical != "" && job.SubmittedBy != "" && job.SubmittedBy == v.canonical) {
		return nil
	}
	if job.HiveProjectID != "" && s.projectReadable(v, job.HiveProjectID, snap) {
		return nil
	}
	return forbidden("you may read only the jobs you submitted or oversee (reading other jobs needs node:admin or job:read_all)")
}

// readScope is the jobs v may read, for a listing: one directory reading for all of them.
// nil scope: every job.
func (s *Service) readScope(ctx context.Context, v jobViewer) (*domain.JobReadScope, error) {
	none := &domain.JobReadScope{}
	if v.trusted {
		return nil, nil
	}
	var snap *domain.DirectorySnapshot
	if s.projectDir != nil {
		snap = s.directory(ctx)
	}
	if !s.gate(v, snap) {
		return none, nil
	}
	return s.readScopeWith(v, snap), nil
}

// readScopeWith is readScope for a viewer that passed the gate with directory reading snap.
func (s *Service) readScopeWith(v jobViewer, snap *domain.DirectorySnapshot) *domain.JobReadScope {
	if v.trusted || v.all {
		return nil
	}
	scope := &domain.JobReadScope{SubmittedBy: v.canonical}
	if !v.usable(snap) {
		return scope
	}
	ids := make([]string, 0, len(snap.Projects))
	for id := range snap.Projects {
		if s.projectReadable(v, id, snap) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	scope.HiveProjectIDs = ids
	return scope
}

// mayRead refuses the caller the job unless it may read it.
func (s *Service) mayRead(ctx context.Context, job *domain.Job) error {
	return s.viewerMayRead(ctx, s.viewerOf(ctx), job)
}

// mayReadID is mayRead for a job known by its id. A caller who reads every job is not
// refused a job that does not exist here, so the read says what it always said.
func (s *Service) mayReadID(ctx context.Context, id string) error {
	_, pinned := delegatedPinOf(ctx)
	v := s.viewerOf(ctx)
	if !pinned && v.trusted {
		return nil
	}
	job, err := s.store.GetJob(ctx, id)
	if errors.Is(err, domain.ErrNotFound) && !pinned && v.all {
		var snap *domain.DirectorySnapshot
		if s.projectDir != nil {
			snap = s.directory(ctx)
		}
		if s.gate(v, snap) {
			return nil
		}
		return forbidden("you may read only the jobs you submitted or oversee, and Hive's directory does not clear you now")
	}
	if err != nil {
		return err
	}
	return s.viewerMayRead(ctx, v, job)
}

// SetProjectDirectory sets Hive's team directory (nil: none, oversight paths refuse).
func (s *Service) SetProjectDirectory(d domain.ProjectDirectory) { s.projectDir = d }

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

// mayBindProject refuses a submit whose hive_project_id the caller may not bind the job to
// ("Project of a job" in the Proto contract). The caller needs job:submit:project:<id>, or
// (a trusted service submitting for others) job:assert_project; a caller holding any
// job:submit:project: grant is project-bound and must name one of its projects. The project
// must exist in a fresh reading of Hive's team directory. Nothing is inferred from owner,
// labels or principal, and a refused project is never dropped to run the job without one.
func (s *Service) mayBindProject(ctx context.Context, id string) error {
	p, ok := rootdomain.CallerFromContext(ctx)
	if ok && isClusterPeer(p) {
		return nil // a head forwards a job it checked
	}
	if ok && s.authPolicy != nil {
		pol := s.authPolicy()
		scopes := s.grantedScopes(jobViewer{principal: p}, domain.CapJobSubmitProjectPrefix)
		switch {
		case id == "" && len(scopes) > 0:
			return forbidden("hive_project_id: your job submit grant is scoped to Hive projects (%s), so a job must name one of them", strings.Join(scopes, ", "))
		case id == "":
			return nil
		case !slices.Contains(scopes, id) && !pol.GrantsExplicit(p, domain.CapJobAssertProject):
			return forbidden("hive_project_id: binding a job to project %s needs %s%s (or %s for a trusted service)", id, domain.CapJobSubmitProjectPrefix, id, domain.CapJobAssertProject)
		}
	} else if id == "" {
		return nil
	}
	if s.projectDir == nil {
		return &domain.ValidationError{Problems: []string{"hive_project_id: no Hive team directory is configured to verify the project"}}
	}
	snap, err := s.projectDir.Snapshot(ctx)
	if err != nil {
		return fmt.Errorf("hive_project_id: %w", domain.ErrDirectoryUnavailable)
	}
	if _, ok := snap.Projects[id]; !ok {
		return &domain.ValidationError{Problems: []string{"hive_project_id: no such project in Hive's team directory"}}
	}
	return nil
}
