// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"errors"
	"time"
)

// Kinds of resource a keyed create makes.
const (
	KeyedKindDrive = "drive"
	KeyedKindVM    = "vm"
)

// Statuses of a keyed record.
const (
	// KeyedPending: the key is reserved and the create has not finished. Found
	// after the create that reserved it is gone, its outcome is not known.
	KeyedPending = "pending"
	// KeyedCreated: the create finished; ResourceID names what it made.
	KeyedCreated = "created"
	// KeyedRemoved: conditional cleanup removed the resource.
	KeyedRemoved = "removed"
)

// Errors of the keyed store.
var (
	// ErrKeyedFenced refuses a use or edit of a resource that conditional
	// cleanup has fenced.
	ErrKeyedFenced = errors.New("resource is being removed by conditional cleanup")
	// ErrKeyedChanged: another key created the resource, or its revision is
	// not the one expected.
	ErrKeyedChanged = errors.New("resource changed since it was created")
	// ErrKeyedInUse: the resource is or was used.
	ErrKeyedInUse = errors.New("resource is or was used")
)

// KeyedRecord is the durable replay record of one keyed create: the replay
// key (Caller, Owner, Operation, Key), the hash of the normalized request
// (secret inputs excluded), the outcome, and the resource's revision and
// lasting "used" mark, which conditional cleanup checks.
type KeyedRecord struct {
	Caller      string
	Owner       string
	Operation   string
	Key         string
	RequestHash string
	Status      string
	Kind        string
	ResourceID  string
	// CreateRevision is the revision the create returned, also on replay.
	CreateRevision int64
	// Revision goes up on every edit or use after the create.
	Revision int64
	// EverUsed is set by the first use and never cleared.
	EverUsed bool
	// Fenced is set by conditional cleanup once its checks pass; every later
	// use or edit is refused.
	Fenced    bool
	CreatedAt time.Time
}

// KeyedStore keeps keyed create records.
type KeyedStore interface {
	// ReserveKeyed inserts rec as pending. When the replay key exists it
	// returns the stored record and inserts nothing.
	ReserveKeyed(ctx context.Context, rec *KeyedRecord) (existing *KeyedRecord, err error)
	// CompleteKeyed records the created resource and its revision.
	CompleteKeyed(ctx context.Context, caller, owner, operation, key, resourceID string, revision int64) error
	// ReleaseKeyed removes a pending reservation whose create failed without
	// any effect, so the key can be used again.
	ReleaseKeyed(ctx context.Context, caller, owner, operation, key string) error
	// GetKeyedByResource returns the record that created a resource.
	GetKeyedByResource(ctx context.Context, kind, resourceID string) (*KeyedRecord, error)
	// NoteKeyedResource bumps the revision of a keyed resource and, when used
	// is true, sets its lasting used mark. It returns ErrKeyedFenced when the
	// resource is fenced and does nothing for a resource without a record.
	NoteKeyedResource(ctx context.Context, kind, resourceID string, used bool) error
	// FenceKeyedResource checks, in one transaction, that expectedKey created
	// the resource, that its revision is expectedRevision and that it was
	// never used, and then fences it. It returns ErrKeyedChanged or
	// ErrKeyedInUse, changing nothing, when a check fails.
	FenceKeyedResource(ctx context.Context, kind, resourceID, expectedKey string, expectedRevision int64) (*KeyedRecord, error)
	// UnfenceKeyedResource lifts a fence when the removal failed before
	// touching the resource.
	UnfenceKeyedResource(ctx context.Context, kind, resourceID string) error
	// MarkKeyedRemoved records that conditional cleanup removed the resource.
	MarkKeyedRemoved(ctx context.Context, kind, resourceID string) error
}

// ClassifyKeyedFence says why a fence of rec was refused: another key
// created it or its revision moved (ErrKeyedChanged), or it was used
// (ErrKeyedInUse). A use outranks a revision change, since every use also
// moves the revision.
func ClassifyKeyedFence(rec *KeyedRecord, expectedKey string, expectedRevision int64) error {
	switch {
	case rec.Key != expectedKey:
		return ErrKeyedChanged
	case rec.Status == KeyedRemoved:
		return nil
	case rec.EverUsed:
		return ErrKeyedInUse
	case rec.Revision != expectedRevision:
		return ErrKeyedChanged
	}
	return ErrKeyedChanged
}
