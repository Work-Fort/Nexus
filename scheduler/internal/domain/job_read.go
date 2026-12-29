package domain

import (
	"context"
	"errors"
)

// JobReadScope is what a caller who doesn't read every job may read: the jobs it submitted
// and the jobs of the listed Hive projects. Both empty: no job.
type JobReadScope struct {
	SubmittedBy    string
	HiveProjectIDs []string
}

// DirectoryProject is a Hive project as Hive's team directory has it now.
type DirectoryProject struct {
	ID string
	// TeamID and TeamSlug name the team that owns the project now.
	TeamID   string
	TeamSlug string
	// LeadAgentIDs are the project's Leads now.
	LeadAgentIDs []string
}

// DirectorySnapshot is one fresh reading of Hive's team directory.
type DirectorySnapshot struct {
	// Projects by Hive project ID.
	Projects map[string]DirectoryProject
	// Unusable lists the canonical identities and agent IDs whose access Hive has
	// quarantined or that are otherwise unavailable: they read nothing through oversight.
	Unusable map[string]bool
	// ActiveAgents are the agents Hive lists with an explicit active access state. An agent
	// acts as a Lead, or as a delegated viewer, only when it is here: a missing agent denies.
	ActiveAgents map[string]bool
}

// ProjectDirectory reads Hive's team directory. Every call is fresh: an adapter revalidates
// any copy it keeps (If-None-Match, 304 or a new snapshot) before it answers, and answers an
// error, never an old copy, when Hive can't be asked. Callers fail closed on an error.
type ProjectDirectory interface {
	Snapshot(ctx context.Context) (*DirectorySnapshot, error)
}

// The explicit-only job capabilities the service checks by name (the policy engine defines
// them; a test keeps both in step).
const (
	CapJobDelegatedRead       = "job:delegated_read"
	CapJobAssertProject       = "job:assert_project"
	CapJobSubmitProjectPrefix = "job:submit:project:"
	CapJobReadProjectPrefix   = "job:read:project:"
	CapJobReadTeamPrefix      = "job:read:team:"
)

// ErrDirectoryUnavailable: Hive's team directory could not be read fresh, so a decision that
// needs it fails closed.
var ErrDirectoryUnavailable = errors.New("Hive's team directory is unavailable")

// ErrArtifactLinkUnavailable: no signed-link artifact delivery backend is configured, so a
// delegated artifact link can't be issued (the viewer was authorized first).
var ErrArtifactLinkUnavailable = errors.New("artifact links are unavailable: no signed-link delivery backend is configured")
