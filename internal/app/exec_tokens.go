// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/nxid"
)

// Exec tokens: short-lived credentials for exec in one run of one VM. The
// contract is "Exec tokens" in Proto's nexus/v1/vm_api.proto.
//
// A token belongs to a run (domain.VMRunInstanceID). Every change of a VM's
// run or owner goes through execTokenVMStore, which ends the tokens that the
// change is the end of and cancels the requests made with them. All of that,
// minting and revoking happen under one lock per VM.

// ErrExecTokenUnknown: this host does not keep the token. It may be another
// host's, or have ended here. It is a domain.ErrExecTokenInvalid.
var ErrExecTokenUnknown = fmt.Errorf("%w: not known here", domain.ErrExecTokenInvalid)

// execTokenEndTimeout bounds ending tokens for a request that is gone.
const execTokenEndTimeout = 10 * time.Second

// execUse is one request being made with an exec token.
type execUse struct {
	hash   string
	cancel context.CancelCauseFunc
}

// WithExecTokenStore enables exec tokens, kept in ts.
func WithExecTokenStore(ts domain.ExecTokenStore) func(*VMService) {
	return func(s *VMService) { s.execTokens = ts }
}

// creatorOf returns the creator to record for a VM made by ctx's caller.
func creatorOf(ctx context.Context) string {
	p, ok := domain.PrincipalFromContext(ctx)
	if !ok {
		return ""
	}
	return domain.CreatorIdentity(p)
}

// authorizeExecTokens checks that the caller may mint (with mint) or revoke
// exec tokens of vm. Only the VM's authenticated creator may, with vm:launch
// and, to mint, also vm:exec for the VM as it is now. Each right is checked by
// itself, so that vm:launch never hands out vm:exec.
func (s *VMService) authorizeExecTokens(ctx context.Context, vm *domain.VM, mint bool) error {
	p, ok := domain.PrincipalFromContext(ctx)
	if !ok {
		return fmt.Errorf("exec tokens need an authenticated caller: %w", domain.ErrForbidden)
	}
	identity := domain.CreatorIdentity(p)
	peer := p.IsClusterPeer()
	if peer {
		// The forwarding host checked the caller's rights, for the VM as it
		// was then.
		c, ok := domain.ExecTokenCallerFromContext(ctx)
		if !ok {
			return fmt.Errorf("a cluster peer can't manage exec tokens for itself: %w", domain.ErrForbidden)
		}
		if c.Owner != vm.Owner || !sameTags(c.Tags, vm.Tags) {
			return fmt.Errorf("VM %s changed while the request was forwarded; try again: %w", vm.ID, domain.ErrConflict)
		}
		identity = c.Identity
	}
	switch {
	case identity == "":
		return fmt.Errorf("exec tokens need an authenticated caller: %w", domain.ErrForbidden)
	case identity == vm.RunsAs || domain.RunsIn(p, vm.RunsAs):
		return fmt.Errorf("%q runs in the VM, so it may not manage its exec tokens: %w", vm.RunsAs, domain.ErrForbidden)
	case identity != vm.Creator:
		return fmt.Errorf("only the creator of a VM may manage its exec tokens: %w", domain.ErrForbidden)
	case peer:
		return nil
	}
	ref := vm.ID
	if ref == "" { // not created yet
		ref = vm.Name
	}
	pe := s.currentPolicy()
	if !pe.VMLaunchAccess(p, ref).Allows(vm.Owner, vm.Tags) {
		return errOutOfScope([]string{capVMLaunch})
	}
	if mint && !pe.VMExecAccess(p, ref).Allows(vm.Owner, vm.Tags) {
		return errOutOfScope([]string{capVMExec})
	}
	return nil
}

func sameTags(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}

// ValidateExecTokenTTL checks a requested lifetime; nil means none was asked for.
func ValidateExecTokenTTL(ttlSec *int32) error {
	if ttlSec != nil && *ttlSec <= 0 {
		return fmt.Errorf("the lifetime of an exec token must be more than 0 seconds: %w", domain.ErrValidation)
	}
	return nil
}

// CheckNewVMExecToken checks, before a VM is created, that its creator will be
// allowed to mint an exec token for it.
func (s *VMService) CheckNewVMExecToken(ctx context.Context, name, owner, runsAs string, tags []string) error {
	if s.execTokens == nil {
		return errNoExecTokens()
	}
	return s.authorizeExecTokens(ctx, &domain.VM{
		Name: name, Owner: owner, Tags: tags, RunsAs: runsAs, Creator: creatorOf(ctx),
	}, true)
}

func errNoExecTokens() error {
	return fmt.Errorf("exec tokens are not enabled: %w", domain.ErrUnavailable)
}

// execTokenVM returns the VM with this ID. A name is not accepted: it can come
// to mean another VM.
func (s *VMService) execTokenVM(ctx context.Context, id string) (*domain.VM, error) {
	if s.execTokens == nil {
		return nil, errNoExecTokens()
	}
	vm, err := s.store.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if vm.ID != id {
		return nil, fmt.Errorf("vm %q: %w", id, domain.ErrNotFound)
	}
	return vm, nil
}

// MintExecToken makes an exec token for the VM's current run or, when it isn't
// running, its next one. It lasts ttlSec from now, but never longer than the
// VM may run. Without ttlSec that limit is the lifetime, or the configured
// default when there is none.
func (s *VMService) MintExecToken(ctx context.Context, vmID string, ttlSec *int32) (*domain.ExecTokenGrant, error) {
	if err := ValidateExecTokenTTL(ttlSec); err != nil {
		return nil, err
	}
	defer s.execTokenLocks.lock(vmID)()
	vm, err := s.execTokenVM(ctx, vmID)
	if err != nil {
		return nil, err
	}
	if err := s.authorizeExecTokens(ctx, vm, true); err != nil {
		return nil, err
	}

	now := s.clock.now()
	runID, from := "", now
	if vm.State == domain.VMStateRunning {
		if vm.StartedAt == nil {
			return nil, fmt.Errorf("the start of the VM's run is not known: %w", domain.ErrInvalidState)
		}
		runID, from = domain.VMRunInstanceID(vm.ID, *vm.StartedAt), *vm.StartedAt
	}
	var expires time.Time // zero: nothing limits the token yet
	if vm.MaxDurationSec > 0 {
		expires = from.Add(time.Duration(vm.MaxDurationSec) * time.Second)
	}
	switch {
	case ttlSec != nil:
		if end := now.Add(time.Duration(*ttlSec) * time.Second); expires.IsZero() || end.Before(expires) {
			expires = end
		}
	case expires.IsZero():
		ttl, err := s.execTokens.ExecTokenDefaultTTL(ctx)
		if err != nil {
			return nil, err
		}
		expires = now.Add(ttl)
	}
	expires = expires.UTC().Truncate(time.Millisecond) // as it is stored
	if !expires.After(now) {
		return nil, fmt.Errorf("the VM has reached its max_duration_sec: %w", domain.ErrInvalidState)
	}

	token, hash, err := domain.NewExecTokenSecret()
	if err != nil {
		return nil, fmt.Errorf("make exec token: %w", err)
	}
	t := &domain.ExecToken{ID: nxid.New(), VMID: vm.ID, Owner: vm.Owner, RunID: runID, CreatedAt: now, ExpiresAt: expires}
	if err := s.execTokens.CreateExecToken(ctx, t, hash); err != nil {
		return nil, err
	}
	log.Info("exec token minted", "vm", vm.ID, "token_id", t.ID, "expires_at", expires)
	return &domain.ExecTokenGrant{ID: t.ID, VMID: vm.ID, Token: token, ExpiresAt: expires}, nil
}

// RevokeExecToken ends one exec token of a VM and what runs with it. A token
// that ended before, or never was, is no error.
func (s *VMService) RevokeExecToken(ctx context.Context, vmID, tokenID string) error {
	return s.revokeExecTokens(ctx, vmID, func(ctx context.Context) error {
		return s.execTokens.DeleteExecToken(ctx, vmID, tokenID)
	})
}

// RevokeExecTokens ends all exec tokens of a VM, also those whose answer the
// creator never got.
func (s *VMService) RevokeExecTokens(ctx context.Context, vmID string) error {
	return s.revokeExecTokens(ctx, vmID, func(ctx context.Context) error {
		return s.execTokens.DeleteExecTokens(ctx, vmID)
	})
}

func (s *VMService) revokeExecTokens(ctx context.Context, vmID string, revoke func(context.Context) error) error {
	defer s.execTokenLocks.lock(vmID)()
	vm, err := s.execTokenVM(ctx, vmID)
	if err != nil {
		return err
	}
	if err := s.authorizeExecTokens(ctx, vm, false); err != nil {
		return err
	}
	if err := revoke(ctx); err != nil {
		return err
	}
	s.recheckExecUses(ctx, vmID)
	log.Info("exec tokens revoked", "vm", vmID)
	return nil
}

// checkExecToken returns the token with this hash if it is valid now, and
// otherwise an ErrExecTokenInvalid. Any other error means it isn't known.
func (s *VMService) checkExecToken(ctx context.Context, hash string) (*domain.ExecToken, error) {
	t, err := s.execTokens.ExecTokenByHash(ctx, hash)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, ErrExecTokenUnknown
	}
	if err != nil {
		return nil, err
	}
	if !s.clock.now().Before(t.ExpiresAt) {
		return nil, domain.ErrExecTokenInvalid
	}
	vm, err := s.store.Get(ctx, t.VMID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, domain.ErrExecTokenInvalid
	}
	if err != nil {
		return nil, err
	}
	run := "" // the next one
	if vm.State == domain.VMStateRunning {
		if vm.StartedAt == nil {
			return nil, domain.ErrExecTokenInvalid
		}
		run = domain.VMRunInstanceID(vm.ID, *vm.StartedAt)
	}
	if vm.Owner != t.Owner || run != t.RunID {
		return nil, domain.ErrExecTokenInvalid
	}
	return t, nil
}

// UseExecToken checks an exec token and returns the context for the request
// made with it, which may run commands in VM vmID and nothing else. The context
// ends with domain.ErrExecTokenInvalid as its cause as soon as the token does.
// The caller calls release when the request is over.
func (s *VMService) UseExecToken(ctx context.Context, token string) (use context.Context, vmID string, release func(), err error) {
	if s.execTokens == nil || !domain.WellFormedExecToken(token) {
		return nil, "", nil, domain.ErrExecTokenInvalid
	}
	hash := domain.HashExecToken(token)
	t, err := s.findExecToken(ctx, hash)
	if err != nil {
		return nil, "", nil, err
	}
	vmID = t.VMID
	// Again under the lock: no change to the VM is halfway through, and the
	// next one finds the use.
	defer s.execTokenLocks.lock(vmID)()
	if t, err = s.checkExecToken(ctx, hash); err != nil {
		return nil, "", nil, err
	}
	ctx, cancel := context.WithCancelCause(domain.WithExecGrant(ctx, vmID))
	u := &execUse{hash: hash, cancel: cancel}
	s.execUsesMu.Lock()
	if s.execUses == nil {
		s.execUses = map[string]map[*execUse]struct{}{}
	}
	if s.execUses[vmID] == nil {
		s.execUses[vmID] = map[*execUse]struct{}{}
	}
	s.execUses[vmID][u] = struct{}{}
	s.execUsesMu.Unlock()
	stopTimer := s.clock.after(t.ExpiresAt.Sub(s.clock.now()), func() { cancel(domain.ErrExecTokenInvalid) })
	return ctx, vmID, func() {
		stopTimer()
		s.execUsesMu.Lock()
		delete(s.execUses[vmID], u)
		if len(s.execUses[vmID]) == 0 {
			delete(s.execUses, vmID)
		}
		s.execUsesMu.Unlock()
		cancel(nil)
	}, nil
}

// findExecToken finds the token's VM, to lock it.
func (s *VMService) findExecToken(ctx context.Context, hash string) (*domain.ExecToken, error) {
	t, err := s.execTokens.ExecTokenByHash(ctx, hash)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, ErrExecTokenUnknown
	}
	return t, err
}

// recheckExecUses cancels the requests whose token isn't valid any more, also
// when that can't be read. The caller holds the VM's exec token lock.
func (s *VMService) recheckExecUses(ctx context.Context, vmID string) {
	s.execUsesMu.Lock()
	uses := make([]*execUse, 0, len(s.execUses[vmID]))
	for u := range s.execUses[vmID] {
		uses = append(uses, u)
	}
	s.execUsesMu.Unlock()
	if len(uses) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), execTokenEndTimeout)
	defer cancel()
	for _, u := range uses {
		if _, err := s.checkExecToken(ctx, u.hash); err != nil {
			u.cancel(domain.ErrExecTokenInvalid)
		}
	}
}

// changeExecTokens runs change on the tokens of a VM and cancels the requests
// of those it ends. The caller holds the VM's exec token lock. A failure is
// only logged: a token of another run or owner is refused anyway.
func (s *VMService) changeExecTokens(ctx context.Context, vmID string, change func(context.Context) error) {
	tctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), execTokenEndTimeout)
	defer cancel()
	if err := change(tctx); err != nil {
		log.Error("end exec tokens", "vm", vmID, "err", err)
	}
}

// endExecTokens ends all exec tokens of a VM that is being deleted.
func (s *VMService) endExecTokens(ctx context.Context, vmID string) {
	if s.execTokens == nil {
		return
	}
	defer s.execTokenLocks.lock(vmID)()
	s.changeExecTokens(ctx, vmID, func(ctx context.Context) error { return s.execTokens.DeleteExecTokens(ctx, vmID) })
	s.recheckExecUses(ctx, vmID)
}

// execTokenVMStore is the service's VM store. It ends exec tokens with the run,
// the owner or the VM they were for.
type execTokenVMStore struct {
	domain.VMStore
	s *VMService
}

func (e *execTokenVMStore) UpdateState(ctx context.Context, id string, state domain.VMState, now time.Time) error {
	defer e.s.execTokenLocks.lock(id)()
	if state != domain.VMStateRunning {
		return e.endRun(ctx, id, func() error { return e.VMStore.UpdateState(ctx, id, state, now) })
	}
	if err := e.VMStore.UpdateState(ctx, id, state, now); err != nil {
		return err
	}
	e.s.changeExecTokens(ctx, id, func(ctx context.Context) error {
		vm, err := e.Get(ctx, id)
		if err != nil {
			return err
		}
		if vm.StartedAt == nil {
			return errors.New("the VM has no start time")
		}
		return e.s.execTokens.BindExecTokens(ctx, id, domain.VMRunInstanceID(id, *vm.StartedAt))
	})
	e.s.recheckExecUses(ctx, id)
	return nil
}

func (e *execTokenVMStore) RecordExit(ctx context.Context, id string, exitCode *int, reason, detail string, stoppedAt time.Time) error {
	defer e.s.execTokenLocks.lock(id)()
	return e.endRun(ctx, id, func() error { return e.VMStore.RecordExit(ctx, id, exitCode, reason, detail, stoppedAt) })
}

// endRun ends the tokens of every run the VM has had, and keeps those for its
// next one. The process is gone, so they end even when record fails.
func (e *execTokenVMStore) endRun(ctx context.Context, id string, record func() error) error {
	e.s.changeExecTokens(ctx, id, func(ctx context.Context) error { return e.s.execTokens.BindExecTokens(ctx, id, "") })
	err := record()
	e.s.recheckExecUses(ctx, id)
	return err
}

func (e *execTokenVMStore) SetOwnerIf(ctx context.Context, id, expected, owner string) (bool, error) {
	defer e.s.execTokenLocks.lock(id)()
	vm, err := e.Get(ctx, id)
	if err != nil {
		return false, err
	}
	// Before the owner changes: tokens that couldn't be removed would be valid
	// again once the VM is given back.
	if vm.Owner == expected && owner != expected && vm.State != domain.VMStateRunning {
		if err := e.s.execTokens.DeleteExecTokens(ctx, id); err != nil {
			return false, err
		}
	}
	ok, err := e.VMStore.SetOwnerIf(ctx, id, expected, owner)
	e.s.recheckExecUses(ctx, id)
	return ok, err
}

func (e *execTokenVMStore) Delete(ctx context.Context, id string) error {
	defer e.s.execTokenLocks.lock(id)()
	e.s.changeExecTokens(ctx, id, func(ctx context.Context) error { return e.s.execTokens.DeleteExecTokens(ctx, id) })
	err := e.VMStore.Delete(ctx, id)
	e.s.recheckExecUses(ctx, id)
	return err
}

// checkExecGrant refuses anything but running commands in the token's own VM,
// named by its ID, to a request made with an exec token.
func checkExecGrant(ctx context.Context, ref string, caps []string) error {
	id, ok := domain.ExecGrantFromContext(ctx)
	if !ok || (ref == id && len(caps) == 1 && caps[0] == capVMExec) {
		return nil
	}
	return fmt.Errorf("an exec token only allows exec in its own VM: %w", domain.ErrForbidden)
}

// execEnded returns an error when the exec token the command runs with ended.
func execEnded(ctx context.Context) error {
	if errors.Is(context.Cause(ctx), domain.ErrExecTokenInvalid) {
		return domain.ErrExecTokenInvalid
	}
	return nil
}

// execBuffered is runtime.Exec for a command that must die with ctx.
func (s *VMService) execBuffered(ctx context.Context, id string, cmd []string) (*domain.ExecResult, error) {
	var stdout, stderr strings.Builder
	code, err := s.runtime.ExecStream(ctx, id, cmd, &stdout, &stderr)
	if err != nil {
		return nil, err
	}
	return &domain.ExecResult{ExitCode: code, Stdout: stdout.String(), Stderr: stderr.String()}, nil
}
