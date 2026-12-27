// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"errors"
	"fmt"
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
	Owner       string
	Operation   string
	Kind        string
	Key         string
	RequestHash string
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
	mu, _ := s.keyedLocks.LoadOrStore(lockKey, &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	defer mu.(*sync.Mutex).Unlock()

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
func (s *VMService) ConditionalDelete(ctx context.Context, kind, id, expectedKey string, expectedRevision int64) (alreadyRemoved bool, err error) {
	if s.keyed == nil {
		return false, fmt.Errorf("keyed creates are not enabled: %w", domain.ErrUnavailable)
	}
	if id == "" || expectedKey == "" || expectedRevision <= 0 {
		return false, fmt.Errorf("resource ID, expected_idempotency_key and expected_revision are required: %w", domain.ErrValidation)
	}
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
		if rec.Key != expectedKey {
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
