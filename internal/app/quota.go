// SPDX-License-Identifier: Apache-2.0
package app

import (
	"fmt"
	"strings"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// capNodeAdmin is the policy capability that lifts owner restrictions.
const capNodeAdmin = "node:admin"

// quotaUsage is what one VM or drive counts against its owner's quotas.
type quotaUsage struct {
	vms, cores, memGiB                               int
	storage                                          int64
	persistentVMs, persistentCores, persistentMemGiB int
}

func (u quotaUsage) add(o quotaUsage, sign int) quotaUsage {
	u.vms += sign * o.vms
	u.cores += sign * o.cores
	u.memGiB += sign * o.memGiB
	u.storage += int64(sign) * o.storage
	u.persistentVMs += sign * o.persistentVMs
	u.persistentCores += sign * o.persistentCores
	u.persistentMemGiB += sign * o.persistentMemGiB
	return u
}

// quotaReservation holds an owner's in-flight usage while a resource is being
// built, so concurrent requests count it before it reaches the store.
type quotaReservation struct {
	svc   *VMService
	owner string
	usage quotaUsage
	done  bool // guarded by svc.quotaMu
}

// reserveQuota runs admit (which may be nil) and, if it passes, records usage
// against owner in the same critical section.
func (s *VMService) reserveQuota(owner string, usage quotaUsage, admit func() error) (*quotaReservation, error) {
	s.quotaMu.Lock()
	defer s.quotaMu.Unlock()
	if admit != nil {
		if err := admit(); err != nil {
			return nil, err
		}
	}
	if s.reserved == nil {
		s.reserved = make(map[string]quotaUsage)
	}
	s.reserved[owner] = s.reserved[owner].add(usage, 1)
	return &quotaReservation{svc: s, owner: owner, usage: usage}, nil
}

// commit persists the reserved resource and drops the reservation together, so
// no quota check counts it twice or not at all.
func (r *quotaReservation) commit(persist func() error) error {
	r.svc.quotaMu.Lock()
	defer r.svc.quotaMu.Unlock()
	err := persist()
	r.releaseLocked()
	return err
}

// release drops the reservation. It is safe to call after commit.
func (r *quotaReservation) release() {
	r.svc.quotaMu.Lock()
	defer r.svc.quotaMu.Unlock()
	r.releaseLocked()
}

func (r *quotaReservation) releaseLocked() {
	if r.done {
		return
	}
	r.done = true
	left := r.svc.reserved[r.owner].add(r.usage, -1)
	if left == (quotaUsage{}) {
		delete(r.svc.reserved, r.owner)
		return
	}
	r.svc.reserved[r.owner] = left
}

func isNodeAdmin(pe *auth.PolicyEngine, p auth.Principal) bool {
	ok, _ := pe.CheckCapability(p, capNodeAdmin)
	return ok
}

// policyOwner returns the owner to record for a resource created by a
// policy-bound principal. Only a node admin may name someone else: quotas count
// by owner, so a free choice would escape them.
func policyOwner(pe *auth.PolicyEngine, p auth.Principal, requested string) (string, error) {
	requested = strings.TrimSpace(requested)
	if isNodeAdmin(pe, p) {
		if requested != "" {
			return requested, nil
		}
		return p.Subject, nil
	}
	if requested != "" && requested != p.Subject {
		return "", fmt.Errorf("%q may not create resources owned by %q: %w", p.Subject, requested, domain.ErrForbidden)
	}
	return p.Subject, nil
}
