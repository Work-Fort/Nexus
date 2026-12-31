// SPDX-License-Identifier: Apache-2.0
package domain

import rootdomain "github.com/Work-Fort/Nexus/internal/domain"

// CallerPolicy is what the live authorization policy says an authenticated caller may do.
type CallerPolicy interface {
	// JobAccess is the jobs and bundles p may submit and control.
	JobAccess(p rootdomain.Principal) JobAccess
	// ImageAccess is the image repositories p may import.
	ImageAccess(p rootdomain.Principal) ImageAccess
	// JobDeviceClasses are the hardware classes p's jobs may use. limited is false when no
	// policy limits them.
	JobDeviceClasses(p rootdomain.Principal) (classes []rootdomain.DeviceClass, limited bool)
	// IsNodeAdmin reports whether p holds node:admin; true when there is no policy.
	IsNodeAdmin(p rootdomain.Principal) bool
	// GrantsAnyCapability reports whether p may use a route that needs one of caps: true when
	// there is no policy or capabilities don't apply to p (as for the HTTP routes).
	GrantsAnyCapability(p rootdomain.Principal, caps ...string) bool
	// MayActFor reports whether caller may name requested as the principal of a request.
	MayActFor(caller rootdomain.Principal, requested string) bool
	// ReadsAllJobs reports whether p may read every job, whoever submitted it (node:admin or
	// job:read_all); true when there is no policy.
	ReadsAllJobs(p rootdomain.Principal) bool
	// GrantsExplicit reports whether p holds capability c by its exact name ("*" and
	// node:admin don't count); true when there is no policy.
	GrantsExplicit(p rootdomain.Principal, c string) bool
	// ExplicitWithPrefix lists the explicit-only scoped capabilities starting with prefix
	// that p holds (job:submit:project:, job:read:project:, job:read:team:); nil without a
	// policy.
	ExplicitWithPrefix(p rootdomain.Principal, prefix string) []string
}

// JobAccess is what a caller may do with jobs and bundles.
type JobAccess interface {
	// All reports whether no job_scope limits the caller.
	All() bool
	// Subject is the only owner that a limited caller's jobs may have.
	Subject() string
	// TypedSubject is the limited caller's identity as a typed owner.
	TypedSubject() string
	// AllowsProfile reports whether build jobs with this profile are covered.
	AllowsProfile(name string) bool
	// Allows reports whether a job with this owner and build profile is covered.
	Allows(owner, profile string) bool
	// Profiles lists the build profiles that a limited caller may use.
	Profiles() string
}

// ImageAccess is the image repositories a caller may use.
type ImageAccess interface {
	// All reports whether no image_scope limits the caller.
	All() bool
	// AllowsRef reports whether the image reference is covered.
	AllowsRef(ref string) bool
	// Repositories lists the repositories that a limited caller may use.
	Repositories() string
}

// Unlimited is the access of a caller that nothing limits.
type Unlimited struct{}

// All is true.
func (Unlimited) All() bool { return true }

// Subject is empty.
func (Unlimited) Subject() string { return "" }

// TypedSubject is empty.
func (Unlimited) TypedSubject() string { return "" }

// AllowsProfile is true.
func (Unlimited) AllowsProfile(string) bool { return true }

// Allows is true.
func (Unlimited) Allows(string, string) bool { return true }

// Profiles is empty.
func (Unlimited) Profiles() string { return "" }

// AllowsRef is true.
func (Unlimited) AllowsRef(string) bool { return true }

// Repositories is empty.
func (Unlimited) Repositories() string { return "" }

// PolicyRules reads and checks runtime authorization policy documents.
type PolicyRules interface {
	// Validate parses raw and runs its assertion tests. assertionFailed reports that the
	// document parses but one of its tests fails.
	Validate(raw []byte) (assertionFailed bool, err error)
	// CheckDelegatedChange refuses a delegated admin's change from oldRaw to newRaw that
	// grants, changes or revokes super-admin rights. An empty oldRaw is an empty policy.
	CheckDelegatedChange(oldRaw, newRaw []byte, bootstrap, caller []string) error
	// Digest is the hex SHA-256 of a raw policy document.
	Digest(raw []byte) string
}

// PolicyHolder is the live database-backed policy.
type PolicyHolder interface {
	// SetRevision swaps raw in as the active revision; on error the active policy stays.
	SetRevision(revision int64, raw []byte) error
	// LegacyPolicy is the deprecated file or URL policy in force while no revision is
	// active, or nil.
	LegacyPolicy() []byte
}
