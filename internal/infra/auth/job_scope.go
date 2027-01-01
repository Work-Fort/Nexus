// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

const capBuildSubmit = "build:submit"

// buildProfileRE is the scheduler's rule for build profile names. A name that
// breaks it could never match a profile.
var buildProfileRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// JobScope limits the build:submit capability of a nexus rule to the caller's
// own build jobs with one of BuildProfiles.
type JobScope struct {
	BuildProfiles []string `json:"build_profiles"`
}

// UnmarshalJSON rejects anything but a scope that names profiles, so that a
// mistake never reads as "all jobs".
func (s *JobScope) UnmarshalJSON(raw []byte) error {
	type plain JobScope
	var in plain
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return fmt.Errorf("job_scope: %w", err)
	}
	if len(in.BuildProfiles) == 0 {
		return errors.New("job_scope.build_profiles must name at least one build profile")
	}
	for _, name := range in.BuildProfiles {
		if !buildProfileRE.MatchString(name) {
			return fmt.Errorf("job_scope.build_profiles: invalid profile name %q", name)
		}
	}
	*s = JobScope(in)
	return nil
}

// checkJobScope rejects a job_scope on a rule whose capabilities it can't limit.
func checkJobScope(rule NexusPolicyRule) error {
	switch {
	case rule.JobScope == nil:
		return nil
	case grantsAll(rule):
		return errors.New("job_scope cannot limit " + unscopedCapabilities + "; grant them in a rule of their own")
	case !slices.Contains(rule.Capabilities, capBuildSubmit):
		return fmt.Errorf("job_scope limits only %q, which the rule does not grant", capBuildSubmit)
	}
	return nil
}

// JobAccess is what a caller may do with jobs and bundles. The zero value is
// nothing.
type JobAccess struct {
	all      bool
	subject  string
	person   bool   // the caller authenticated by OIDC: a person, not an agent or service
	name     string // a person's subject as the token names it, without "oidc:"
	profiles map[string]bool
}

// All reports whether no job_scope limits the caller.
func (a JobAccess) All() bool { return a.all }

// Subject is the only owner that a limited caller's jobs may have.
func (a JobAccess) Subject() string { return a.subject }

// TypedSubject is the limited caller's identity as a typed owner: "user:<subject>" for a
// person authenticated by OIDC, "agent:<subject>" for a certificate or other principal.
func (a JobAccess) TypedSubject() string {
	if a.subject == "" {
		return ""
	}
	if a.person {
		if a.name != "" {
			return "user:" + a.name
		}
		return "user:" + a.subject
	}
	return "agent:" + a.subject
}

// AllowsProfile reports whether a covers build jobs with this profile.
func (a JobAccess) AllowsProfile(name string) bool { return a.all || a.profiles[name] }

// Allows reports whether a covers a job with this owner and build profile: the owner is the
// caller's subject, plain or typed. The profile of a job that is not a build is "".
func (a JobAccess) Allows(owner, profile string) bool {
	return a.all || (a.subject != "" && (owner == a.subject || owner == a.TypedSubject()) && a.profiles[profile])
}

// Profiles lists the build profiles that a limited caller may use.
func (a JobAccess) Profiles() string {
	names := make([]string, 0, len(a.profiles))
	for name := range a.profiles {
		names = append(names, name)
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}

// JobAccess returns the jobs p may submit and control, once the request itself
// was admitted. A caller that a rule with a job_scope matches is limited to the
// profiles of all such rules, unless another rule grants it build:submit
// without one, or grants "*", node:admin, policy:admin or policy:delegate. An acl rule does not lift the limit.
func (e *PolicyEngine) JobAccess(p Principal) JobAccess {
	hasScope := func(rule NexusPolicyRule) bool { return rule.JobScope != nil }
	if e.scopeExempt(p, hasScope) {
		return JobAccess{all: true}
	}
	identities := e.expandIdentities(p)
	a := JobAccess{subject: p.Subject, person: p.IsOIDC(), name: p.OIDCSubject(), profiles: map[string]bool{}}
	for _, rule := range e.nexusRules {
		if !matchSrc(rule.Principals, identities) {
			continue
		}
		if rule.JobScope == nil {
			if grantsAll(rule) || slices.Contains(rule.Capabilities, capBuildSubmit) {
				return JobAccess{all: true}
			}
			continue
		}
		for _, name := range rule.JobScope.BuildProfiles {
			a.profiles[name] = true
		}
	}
	a.all = len(a.profiles) == 0 // no rule with a job_scope matches
	return a
}
