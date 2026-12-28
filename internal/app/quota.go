// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"fmt"
	"math"
	"strings"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// capNodeAdmin is the policy capability that lifts owner restrictions.
const capNodeAdmin = "node:admin"

// quotaUsage is what one VM or drive counts against its owner's quotas.
type quotaUsage struct {
	vms, cores, memMiB                               int
	storage                                          int64
	persistentVMs, persistentCores, persistentMemMiB int
}

func (u quotaUsage) add(o quotaUsage, sign int) quotaUsage {
	u.vms += sign * o.vms
	u.cores += sign * o.cores
	u.memMiB += sign * o.memMiB
	u.storage += int64(sign) * o.storage
	u.persistentVMs += sign * o.persistentVMs
	u.persistentCores += sign * o.persistentCores
	u.persistentMemMiB += sign * o.persistentMemMiB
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

func isNodeAdmin(pe domain.AppPolicy, p domain.Principal) bool {
	ok, _ := pe.CheckCapability(p, capNodeAdmin)
	return ok
}

// policyOwner returns the owner to record for a resource created by a
// policy-bound principal. Only a node admin may name someone else: quotas count
// by owner, so a free choice would escape them.
func policyOwner(pe domain.AppPolicy, p domain.Principal, requested string) (string, error) {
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

// maxSizeBytes bounds a single drive or root size. Quota sums are int64, so an
// unbounded size could wrap negative and pass every check.
const maxSizeBytes = 1 << 60

func checkSize(what string, n uint64) error {
	if n > maxSizeBytes {
		return fmt.Errorf("%s %d is too large: %w", what, n, domain.ErrValidation)
	}
	return nil
}

// policyCaller returns the request's principal, whether it is a remote one (not
// loopback or internal), and the policy binding it, which is domain.OpenPolicy when none does.
func (s *VMService) policyCaller(ctx context.Context) (p domain.Principal, remote bool, pe domain.AppPolicy) {
	p, ok := domain.PrincipalFromContext(ctx)
	remote = ok && !(p.AuthMethod == "loopback" && p.Subject == "loopback")
	pe = domain.OpenPolicy{}
	if remote {
		pe = s.currentPolicy()
	}
	return p, remote, pe
}

// reserveVM checks a new VM, plus driveBytes of drives that come with it,
// against p's limits and reserves them for owner. With a nil pe it only
// reserves, and the returned limits are zero (nothing to clamp).
func (s *VMService) reserveVM(ctx context.Context, pe domain.AppPolicy, p domain.Principal, owner string, params domain.CreateVMParams, driveBytes int64) (*quotaReservation, domain.NexusPolicyLimits, error) {
	usage := quotaUsage{vms: 1, cores: params.Cores, memMiB: params.MemoryMiB, storage: params.RootSize + driveBytes}
	persistent := domain.HasTag(params.Tags, domain.TagDoNotReap)
	if persistent {
		usage.persistentVMs, usage.persistentCores, usage.persistentMemMiB = 1, params.Cores, params.MemoryMiB
	}
	reserve := domain.HasTag(params.Tags, domain.TagReserveMemory)
	var limits domain.NexusPolicyLimits
	var admit func() error
	if pe.Bound() {
		params.RootSize += driveBytes // all storage this request adds
		admit = func() error {
			var err error
			if limits, err = s.enforceVMPolicyQuotas(ctx, pe, p, params); err != nil {
				return err
			}
			// Under vm-root-check: warn the container logs this instead
			// (see rootPolicyDenied).
			if params.AllowRoot && !limits.AllowRoot && s.rootCheck() == domain.RootCheckEnforce {
				return fmt.Errorf("policy does not allow allow_root for %q: %w", p.Subject, domain.ErrForbidden)
			}
			if reserve && !limits.AllowDoNotReap {
				return fmt.Errorf("policy does not allow tag %q for %q: %w", domain.TagReserveMemory, p.Subject, domain.ErrForbidden)
			}
			if persistent {
				return s.enforcePersistentPolicy(ctx, limits, p.Subject, "", params.Cores, params.MemoryMiB)
			}
			return nil
		}
	}
	quota, err := s.reserveQuota(owner, usage, admit)
	return quota, limits, err
}

// growStorage adds extra bytes of storage to a reservation that reserveVM
// made for params plus driveBytes, after checking the larger total against p's
// limits. A nil pe only grows the reservation.
func (s *VMService) growStorage(ctx context.Context, r *quotaReservation, pe domain.AppPolicy, p domain.Principal, params domain.CreateVMParams, driveBytes, extra int64) error {
	s.quotaMu.Lock()
	defer s.quotaMu.Unlock()
	if r.done {
		return fmt.Errorf("quota reservation already released: %w", domain.ErrInvalidState)
	}
	// The check counts the owner's reservations, which this one is part of.
	s.reserved[r.owner] = s.reserved[r.owner].add(r.usage, -1)
	if pe.Bound() {
		params.RootSize += driveBytes + extra
		if _, err := s.enforceVMPolicyQuotas(ctx, pe, p, params); err != nil {
			s.reserved[r.owner] = s.reserved[r.owner].add(r.usage, 1)
			return err
		}
	}
	r.usage.storage += extra
	s.reserved[r.owner] = s.reserved[r.owner].add(r.usage, 1)
	return nil
}

// enforceResourceChange checks vm's new cores and memory against the limits of
// its owner, counting them instead of its current ones. Only what grows is
// checked, so an owner over a limit can still lower the other values. The caller
// holds s.quotaMu.
func (s *VMService) enforceResourceChange(ctx context.Context, pe domain.AppPolicy, p domain.Principal, vm *domain.VM, cores, memMiB int) error {
	// Lowering positive limits needs no check. A 0 (no limit) does, since
	// under a cap it is refused.
	if cores > 0 && memMiB > 0 && cores <= vm.Cores && memMiB <= vm.MemoryMiB {
		return nil
	}
	owner := strings.TrimSpace(vm.Owner)
	var limits domain.NexusPolicyLimits
	matched := false
	if owner != "" && owner != p.Subject {
		limits, matched = pe.EffectiveLimits(domain.Principal{Subject: owner})
	}
	if !matched {
		// The caller owns the VM, or the policy doesn't know its owner.
		if limits, matched = pe.EffectiveLimits(p); !matched {
			return fmt.Errorf("policy denies VM resources for %q: %w", p.Subject, domain.ErrForbidden)
		}
	}
	persistent := domain.HasTag(vm.Tags, domain.TagDoNotReap)
	if persistent && !limits.AllowDoNotReap {
		return fmt.Errorf("policy does not allow tag %q for %q: %w", domain.TagDoNotReap, owner, domain.ErrForbidden)
	}

	vms, err := s.store.List(ctx, domain.VMFilter{})
	if err != nil {
		return fmt.Errorf("list VMs for quota check: %w", err)
	}
	others := s.reserved[owner]
	for _, o := range vms {
		if o.ID == vm.ID || strings.TrimSpace(o.Owner) != owner {
			continue
		}
		others.cores += o.Cores
		others.memMiB += o.MemoryMiB
		if domain.HasTag(o.Tags, domain.TagDoNotReap) {
			others.persistentCores += o.Cores
			others.persistentMemMiB += o.MemoryMiB
		}
	}
	check := func(what, field string, from, to, used, limit int) error {
		if limit <= 0 {
			return nil
		}
		if to <= 0 {
			return fmt.Errorf("policy caps %s at %d: explicit %s (> 0) is required: %w", what, limit, field, domain.ErrForbidden)
		}
		// Lowering a positive limit is always allowed; raising one, or setting
		// one on a VM that had none (0), must fit. Not used+to > limit, which a
		// huge value would overflow.
		if (from > 0 && to <= from) || to <= limit-used {
			return nil
		}
		return fmt.Errorf("%s quota exceeded (%d in use by other VMs, %d requested, limit %d): %w", what, used, to, limit, domain.ErrForbidden)
	}
	if err := check("cpu cores", "cores", vm.Cores, cores, others.cores, limits.MaxCores); err != nil {
		return err
	}
	if err := check("memory MiB", "memory_mib", vm.MemoryMiB, memMiB, others.memMiB, capMiB(limits.MaxMemoryGiB)); err != nil {
		return err
	}
	if !persistent {
		return nil
	}
	if err := check("persistent cpu cores", "cores", vm.Cores, cores, others.persistentCores, limits.MaxPersistentCores); err != nil {
		return err
	}
	return check("persistent memory MiB", "memory_mib", vm.MemoryMiB, memMiB, others.persistentMemMiB, capMiB(limits.MaxPersistentMemoryGiB))
}

// capMiB converts a policy memory cap, which stays in GiB, to MiB so that
// VM memory limits are compared exactly. It saturates instead of overflowing.
func capMiB(gib int) int {
	if gib > math.MaxInt/domain.MiBPerGiB {
		return math.MaxInt
	}
	return gib * domain.MiBPerGiB
}

// clampTimeouts applies the policy's idle and duration caps. A timeout of 0
// means none, so it takes the cap.
func clampTimeouts(limits domain.NexusPolicyLimits, idleSec, maxSec int) (int, int) {
	clamp := func(sec, capMinutes int) int {
		if c := capMinutes * 60; c > 0 && (sec == 0 || sec > c) {
			return c
		}
		return sec
	}
	return clamp(idleSec, limits.MaxIdleMinutes), clamp(maxSec, limits.MaxDurationMinutes)
}

// clampStoppedTTL returns the stopped TTL for a new VM. Under a policy
// (policyBound), every VM gets one: the request's, capped by the policy's
// stopped_ttl_sec, or the default when it sets none. Without a policy, a VM
// that is already reaped while running (idle timeout or max duration) gets
// the default when it asks for none, and other VMs keep what they asked for
// (0 = kept until deleted).
func (s *VMService) clampStoppedTTL(policyBound bool, limits domain.NexusPolicyLimits, requested, idleSec, maxSec int) int {
	def := s.config.DefaultStoppedTTLSec
	if def == 0 {
		def = DefaultStoppedTTLSec
	}
	if def < 0 {
		def = 0
	}
	if policyBound {
		limit := def
		if limits.StoppedTTLSec > 0 {
			limit = limits.StoppedTTLSec
		}
		if limit > 0 && (requested == 0 || requested > limit) {
			return limit
		}
		return requested
	}
	if requested == 0 && (idleSec > 0 || maxSec > 0) {
		return def
	}
	return requested
}
