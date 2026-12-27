// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// Keyed creates and conditional cleanup (workfort.nexus.v1
// keyed_create_api.proto, workfort.common.v1 provisioning.proto).

// Errors of keyed creates.
var (
	// ErrIdempotencyConflict: the key was used for a different request.
	ErrIdempotencyConflict = errors.New("idempotency key was used for a different request")
	// ErrOutcomeUnknown: a create with this key started and its outcome is not
	// known. It needs reconciliation, never a second create.
	ErrOutcomeUnknown = errors.New("outcome of the create with this idempotency key is not known")
	// ErrKeyedResourceGone: the key created a resource that no longer exists.
	ErrKeyedResourceGone = errors.New("the resource this idempotency key created no longer exists")
)

// keyedCreateRevision is the revision every keyed create returns.
const keyedCreateRevision int64 = 1

// MaxIdempotencyKeyLen is the longest idempotency key accepted.
const MaxIdempotencyKeyLen = 128

// WithKeyedStore enables keyed creates and conditional cleanup, kept in ks.
func WithKeyedStore(ks domain.KeyedStore) func(*VMService) {
	return func(s *VMService) { s.keyed = ks }
}

// KeyedEnabled reports whether keyed creates are available.
func (s *VMService) KeyedEnabled() bool { return s.keyed != nil }

// KeyedCaller is the server-derived caller part of a replay key: the
// authenticated identity, or "local" for calls without one (loopback, an
// unauthenticated trusted daemon, cluster peers).
func KeyedCaller(ctx context.Context) string {
	if p, ok := auth.CallerFromContext(ctx); ok {
		return p.AuthMethod + ":" + p.Subject
	}
	return "local"
}

// noteKeyed records an edit (used=false) or a use (used=true) of a resource a
// keyed create made. It refuses one that conditional cleanup has fenced.
func (s *VMService) noteKeyed(ctx context.Context, kind, id string, used bool) error {
	if s.keyed == nil || id == "" {
		return nil
	}
	err := s.keyed.NoteKeyedResource(ctx, kind, id, used)
	if errors.Is(err, domain.ErrKeyedFenced) {
		return fmt.Errorf("%w: %w", err, domain.ErrInvalidState)
	}
	return err
}

// KeyedCreateParams describe one keyed create.
type KeyedCreateParams struct {
	// Owner is the effective owner (see KeyedOwner).
	Owner       string
	Operation   string
	Kind        string
	Key         string
	RequestHash string
	// Tags are the requested tags, checked again on replay.
	Tags []string
}

// KeyedOwner resolves the owner a create would give the resource, the way
// CreateDrive and CreateVM do: an empty owner is the authenticated caller,
// and under a policy only node admins may name another owner. The replay key
// and the request hash use it, so "" and the caller's own name are one key.
func (s *VMService) KeyedOwner(ctx context.Context, requested string) (string, error) {
	owner := strings.TrimSpace(requested)
	principal, remote, pe := s.policyCaller(ctx)
	if owner == "" && remote && principal.Subject != "" {
		owner = principal.Subject
	}
	if pe != nil {
		return policyOwner(pe, principal, requested)
	}
	return owner, nil
}

// authorizeKeyedReplay checks again, against current policy, that the
// caller may create this resource: rights revoked since the first call
// refuse the replay.
func (s *VMService) authorizeKeyedReplay(ctx context.Context, p KeyedCreateParams) error {
	switch p.Kind {
	case domain.KeyedKindDrive:
		return s.authorizeNewDrive(ctx, p.Owner, p.Tags)
	case domain.KeyedKindVM:
		return s.authorizeNewVM(ctx, p.Owner, p.Tags)
	}
	return fmt.Errorf("unknown kind %q: %w", p.Kind, domain.ErrValidation)
}

// keyedLockMap holds one mutex per replay key while it is in use; entries
// go away when their last user unlocks, so the map never grows over uptime.
type keyedLockMap struct {
	mu    sync.Mutex
	locks map[string]*keyedLock
}

type keyedLock struct {
	mu   sync.Mutex
	refs int
}

// lock takes the mutex of key and returns its unlock.
func (m *keyedLockMap) lock(key string) func() {
	m.mu.Lock()
	if m.locks == nil {
		m.locks = map[string]*keyedLock{}
	}
	l := m.locks[key]
	if l == nil {
		l = &keyedLock{}
		m.locks[key] = l
	}
	l.refs++
	m.mu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		m.mu.Lock()
		l.refs--
		if l.refs == 0 {
			delete(m.locks, key)
		}
		m.mu.Unlock()
	}
}

// size reports how many keys hold a lock entry (tests).
func (m *keyedLockMap) size() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.locks)
}

// KeyedCreate runs create at most once per replay key. A replay of the same
// request returns the stored record (Replayed true) without running create.
func (s *VMService) KeyedCreate(ctx context.Context, p KeyedCreateParams, create func(context.Context) (string, error)) (rec *domain.KeyedRecord, replayed bool, err error) {
	if s.keyed == nil {
		return nil, false, fmt.Errorf("keyed creates are not enabled: %w", domain.ErrUnavailable)
	}
	if strings.TrimSpace(p.Key) == "" || len(p.Key) > MaxIdempotencyKeyLen {
		return nil, false, fmt.Errorf("idempotency_key is required, at most %d characters: %w", MaxIdempotencyKeyLen, domain.ErrValidation)
	}
	caller := KeyedCaller(ctx)
	// One create per replay key at a time in this process: a concurrent
	// replay waits and then sees the outcome.
	lockKey := strings.Join([]string{caller, p.Owner, p.Operation, p.Key}, "\x00")
	defer s.keyedLocks.lock(lockKey)()

	existing, err := s.keyed.ReserveKeyed(ctx, &domain.KeyedRecord{
		Caller: caller, Owner: p.Owner, Operation: p.Operation, Key: p.Key,
		RequestHash: p.RequestHash, Kind: p.Kind, CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		return nil, false, fmt.Errorf("%w: %w", err, domain.ErrUnavailable)
	}
	if existing != nil {
		switch {
		case existing.RequestHash != p.RequestHash:
			return nil, false, ErrIdempotencyConflict
		case existing.Status == domain.KeyedPending:
			return nil, false, ErrOutcomeUnknown
		case existing.Status == domain.KeyedRemoved:
			return nil, false, ErrKeyedResourceGone
		}
		if err := s.authorizeKeyedReplay(ctx, p); err != nil {
			return nil, false, err
		}
		return existing, true, nil
	}
	id, cerr := create(ctx)
	if cerr != nil {
		if noEffect(cerr) {
			if rerr := s.keyed.ReleaseKeyed(context.WithoutCancel(ctx), caller, p.Owner, p.Operation, p.Key); rerr != nil {
				return nil, false, ErrOutcomeUnknown
			}
		}
		return nil, false, cerr
	}
	if err := s.keyed.CompleteKeyed(context.WithoutCancel(ctx), caller, p.Owner, p.Operation, p.Key, id, keyedCreateRevision); err != nil {
		return nil, false, ErrOutcomeUnknown
	}
	return &domain.KeyedRecord{
		Caller: caller, Owner: p.Owner, Operation: p.Operation, Key: p.Key, RequestHash: p.RequestHash,
		Status: domain.KeyedCreated, Kind: p.Kind, ResourceID: id,
		CreateRevision: keyedCreateRevision, Revision: keyedCreateRevision,
	}, false, nil
}

// noEffect reports errors a create returns before it changes anything, so
// the key may be used again.
func noEffect(err error) bool {
	for _, e := range []error{domain.ErrValidation, domain.ErrAlreadyExists, domain.ErrForbidden, domain.ErrNotFound, domain.ErrInsufficientCapacity} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// ConditionalDelete removes the drive or VM id when expectedKey created it,
// its revision is still expectedRevision and it was never used. Checks and
// a fence against new uses happen in one store transaction before anything
// is removed; a failed check changes nothing.
//
// cleanupKey is the cleanup's own idempotency key, kept per caller with the
// resource ID, expected key and expected revision: the same key with the same
// inputs replays (already_removed once removed), with other inputs it is
// ErrIdempotencyConflict.
func (s *VMService) ConditionalDelete(ctx context.Context, kind, id, cleanupKey, expectedKey string, expectedRevision int64) (alreadyRemoved bool, err error) {
	if s.keyed == nil {
		return false, fmt.Errorf("keyed creates are not enabled: %w", domain.ErrUnavailable)
	}
	if id == "" || expectedKey == "" || expectedRevision <= 0 {
		return false, fmt.Errorf("resource ID, expected_idempotency_key and expected_revision are required: %w", domain.ErrValidation)
	}
	if strings.TrimSpace(cleanupKey) == "" || len(cleanupKey) > MaxIdempotencyKeyLen {
		return false, fmt.Errorf("idempotency_key is required, at most %d characters: %w", MaxIdempotencyKeyLen, domain.ErrValidation)
	}
	caller := KeyedCaller(ctx)
	op := "conditional-delete-" + kind
	sum := sha256.Sum256([]byte(strings.Join([]string{kind, id, expectedKey, strconv.FormatInt(expectedRevision, 10)}, "\x00")))
	hash := hex.EncodeToString(sum[:])
	defer s.keyedLocks.lock(strings.Join([]string{caller, "", op, cleanupKey}, "\x00"))()
	existing, err := s.keyed.ReserveKeyed(ctx, &domain.KeyedRecord{
		Caller: caller, Operation: op, Key: cleanupKey, RequestHash: hash,
		Kind: keyedCleanupKind(kind), CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		return false, fmt.Errorf("%w: %w", err, domain.ErrUnavailable)
	}
	if existing != nil && existing.RequestHash != hash {
		return false, ErrIdempotencyConflict
	}
	if existing != nil && existing.Status == domain.KeyedCreated {
		// This cleanup removed the resource already.
		return true, nil
	}
	// A pending record is a cleanup that did not finish: checks and removal
	// are safe to run again.
	gone, err := s.conditionalDelete(ctx, kind, id, expectedKey, expectedRevision)
	if err != nil {
		if existing == nil {
			_ = s.keyed.ReleaseKeyed(context.WithoutCancel(ctx), caller, "", op, cleanupKey)
		}
		return false, err
	}
	if cerr := s.keyed.CompleteKeyed(context.WithoutCancel(ctx), caller, "", op, cleanupKey, id, expectedRevision); cerr != nil {
		return false, fmt.Errorf("%w: %w", cerr, domain.ErrUnavailable)
	}
	return gone, nil
}

// keyedCleanupKind is the record kind of a cleanup's own key, apart from
// the kinds of created resources so GetKeyedByResource never finds it.
func keyedCleanupKind(kind string) string { return "cleanup-" + kind }

func (s *VMService) conditionalDelete(ctx context.Context, kind, id, expectedKey string, expectedRevision int64) (alreadyRemoved bool, err error) {
	rec, err := s.keyed.GetKeyedByResource(ctx, kind, id)
	if errors.Is(err, domain.ErrNotFound) {
		// Not created by a keyed create: never removed this way.
		if _, gerr := s.authorizeKeyedDelete(ctx, kind, id); gerr != nil {
			return false, gerr
		}
		return false, domain.ErrKeyedChanged
	}
	if err != nil {
		return false, fmt.Errorf("%w: %w", err, domain.ErrUnavailable)
	}
	if rec.Status == domain.KeyedRemoved {
		if rec.Key != expectedKey || rec.Revision != expectedRevision {
			return false, domain.ErrKeyedChanged
		}
		if rec.Caller != KeyedCaller(ctx) {
			if _, gerr := s.authorizeKeyedDelete(ctx, kind, id); gerr != nil {
				return false, gerr
			}
		}
		return true, nil
	}
	if _, err := s.authorizeKeyedDelete(ctx, kind, id); err != nil {
		return false, err
	}
	if kind == domain.KeyedKindDrive {
		// A credential that isn't retired makes the drive used; one only
		// with retired credentials is not (keyed_create_api.proto).
		active, err := s.driveHasActiveCredential(ctx, id)
		if err != nil {
			return false, fmt.Errorf("%w: %w", err, domain.ErrUnavailable)
		}
		if active {
			return false, domain.ErrKeyedInUse
		}
	}
	if _, err := s.keyed.FenceKeyedResource(ctx, kind, id, expectedKey, expectedRevision); err != nil {
		return false, err
	}
	var derr error
	switch kind {
	case domain.KeyedKindDrive:
		derr = s.DeleteDrive(ctx, id)
	case domain.KeyedKindVM:
		derr = s.DeleteVM(ctx, id)
	}
	if derr != nil && !errors.Is(derr, domain.ErrNotFound) {
		if noEffect(derr) || errors.Is(derr, domain.ErrInvalidState) || errors.Is(derr, domain.ErrDriveAttached) {
			_ = s.keyed.UnfenceKeyedResource(context.WithoutCancel(ctx), kind, id)
		}
		return false, derr
	}
	if err := s.keyed.MarkKeyedRemoved(context.WithoutCancel(ctx), kind, id); err != nil {
		return false, fmt.Errorf("%w: %w", err, domain.ErrUnavailable)
	}
	return false, nil
}

// authorizeKeyedDelete checks the caller may delete the resource. A
// resource that is gone reports ErrNotFound.
func (s *VMService) authorizeKeyedDelete(ctx context.Context, kind, id string) (bool, error) {
	switch kind {
	case domain.KeyedKindDrive:
		if s.driveStore == nil {
			return false, fmt.Errorf("drives not enabled: %w", domain.ErrValidation)
		}
		d, err := s.driveStore.GetDrive(ctx, id)
		if err != nil {
			return false, err
		}
		return true, s.authorizeDrive(ctx, d, driveChangeCaps...)
	case domain.KeyedKindVM:
		vm, err := s.store.Get(ctx, id)
		if err != nil {
			return false, err
		}
		_, err = s.resolveToChange(ctx, vm.ID, capVMDelete)
		return true, err
	}
	return false, fmt.Errorf("unknown kind %q: %w", kind, domain.ErrValidation)
}
