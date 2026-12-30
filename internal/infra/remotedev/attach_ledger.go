// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"errors"
	"sync"
	"time"
)

// AttachTarget is exactly one VM run or one job attempt that a create-time
// attach is bound to. Exactly one of the two pairs is set, both fields of it
// non-empty.
type AttachTarget struct {
	VMID         string
	VMInstanceID string
	JobID        string
	AttemptID    string
}

// Valid reports whether t names exactly one complete VM run or job attempt.
// An empty ID is never a wildcard.
func (t AttachTarget) Valid() bool {
	vm := t.VMID != "" || t.VMInstanceID != ""
	job := t.JobID != "" || t.AttemptID != ""
	switch {
	case vm && job:
		return false
	case vm:
		return t.VMID != "" && t.VMInstanceID != ""
	case job:
		return t.JobID != "" && t.AttemptID != ""
	}
	return false
}

// AttachBinding is the set of inputs a create-time attach's request_id is
// bound to on the device node. ttl is deliberately not part of it: only the
// first request sets the lease duration.
type AttachBinding struct {
	TransportPeer             string
	CallerSubject             string
	CallerOrigin              string
	WorkerPrincipal           string
	Target                    AttachTarget
	DeviceID                  string
	ExpectedOwner             string
	ExpectedKind              string
	ExpectedSerial            string
	ExpectedRegistrationEpoch uint64
}

// AttachState is where one request_id stands.
type AttachState int

const (
	// AttachPending: a reservation exists but is not committed yet.
	AttachPending AttachState = iota + 1
	// AttachCommitted: the lease is durably committed.
	AttachCommitted
	// AttachEnded: released, expired or cancelled. The request_id stays
	// used and never gets another lease.
	AttachEnded
)

// Errors of AttachLedger.Begin.
var (
	// ErrRequestIDConflict: the request_id is bound to other inputs, or its
	// lease or reservation has ended (409 REQUEST_ID_CONFLICT).
	ErrRequestIDConflict = errors.New("request_id conflict")
	// ErrAttachPending: the request_id's reservation is still in flight; the
	// caller answers 503 UNAVAILABLE and never makes a second reservation.
	ErrAttachPending = errors.New("attach reservation still pending")
)

// AttachRecord is the ledger's view of one request_id.
type AttachRecord struct {
	RequestID  string
	Binding    AttachBinding
	State      AttachState
	LeaseID    string
	Generation uint64
	Endpoint   string
	// ExpiresAt is set by the first request only; repeats never move it.
	ExpiresAt time.Time
	// UntilRevoked: the lease has no deadline (ExpiresAt is zero); it ends
	// only with its lease.
	UntilRevoked bool
}

// AttachLedger binds create-time attach request_ids to their inputs and
// outcome on the device node (POST /v1/peer/remote-devices/{id}/attach). It
// keeps every request_id after its lease ended, so a repeat can never lease
// again. It is safe for concurrent use.
//
// A caller must re-check authorization against the current policy on every
// repeat before acting on what Begin returns.
type AttachLedger struct {
	now func() time.Time

	mu      sync.Mutex
	records map[string]*AttachRecord
	pending map[string]chan struct{}
}

// NewAttachLedger returns an empty ledger. now may be nil (time.Now).
func NewAttachLedger(now func() time.Time) *AttachLedger {
	if now == nil {
		now = time.Now
	}
	return &AttachLedger{now: now, records: map[string]*AttachRecord{}, pending: map[string]chan struct{}{}}
}

// Begin admits a request. For a new request_id it records a pending
// reservation with the first-write expiry now+ttl and reports fresh=true:
// the caller then reserves, creates the bridge and calls Commit or Cancel.
// For a known request_id with identical inputs it returns the committed
// record (fresh=false). Other inputs, or an ended record, are
// ErrRequestIDConflict; a pending one is ErrAttachPending. A committed
// record whose expiry has passed is ended on the spot and conflicts.
func (l *AttachLedger) Begin(requestID string, b AttachBinding, ttl time.Duration) (rec AttachRecord, fresh bool, err error) {
	return l.BeginDuration(requestID, b, l.now().Add(ttl), false)
}

// BeginDuration is Begin with the first-write duration given as an absolute
// deadline, or as untilRevoked (expiresAt then zero: no deadline).
func (l *AttachLedger) BeginDuration(requestID string, b AttachBinding, expiresAt time.Time, untilRevoked bool) (rec AttachRecord, fresh bool, err error) {
	if untilRevoked {
		expiresAt = time.Time{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	r, ok := l.records[requestID]
	if !ok {
		r = &AttachRecord{RequestID: requestID, Binding: b, State: AttachPending, ExpiresAt: expiresAt, UntilRevoked: untilRevoked}
		l.records[requestID] = r
		l.pending[requestID] = make(chan struct{})
		return *r, true, nil
	}
	if r.Binding != b {
		return AttachRecord{}, false, ErrRequestIDConflict
	}
	if r.State == AttachCommitted && r.expired(l.now()) {
		l.endLocked(r)
	}
	switch r.State {
	case AttachPending:
		return AttachRecord{}, false, ErrAttachPending
	case AttachEnded:
		return AttachRecord{}, false, ErrRequestIDConflict
	}
	return *r, false, nil
}

// Wait returns a channel closed once requestID leaves the pending state, or
// nil when it is not pending.
func (l *AttachLedger) Wait(requestID string) <-chan struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.pending[requestID]
}

// Commit turns a pending reservation into the committed lease. It refuses
// (false) when the reservation has ended meanwhile or its expiry passed, so
// an end that overtakes the commit wins and the lease is never committed.
func (l *AttachLedger) Commit(requestID, leaseID string, generation uint64, endpoint string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, ok := l.records[requestID]
	if !ok || r.State != AttachPending {
		return false
	}
	if r.expired(l.now()) {
		l.endLocked(r)
		return false
	}
	r.State, r.LeaseID, r.Generation, r.Endpoint = AttachCommitted, leaseID, generation, endpoint
	l.unblockLocked(requestID)
	return true
}

// Cancel ends a pending or committed request_id; it stays used.
func (l *AttachLedger) Cancel(requestID string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if r, ok := l.records[requestID]; ok {
		l.endLocked(r)
	}
}

// EndLease ends whichever request_id holds leaseID (released, expired or
// fenced). It reports whether one did.
func (l *AttachLedger) EndLease(leaseID string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, r := range l.records {
		if r.LeaseID == leaseID && r.State != AttachEnded {
			l.endLocked(r)
			return true
		}
	}
	return false
}

// Committed reports whether leaseID is committed and unexpired: the answer
// of /confirm's committed field.
func (l *AttachLedger) Committed(leaseID string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, r := range l.records {
		if r.LeaseID == leaseID {
			return r.State == AttachCommitted && !r.expired(l.now())
		}
	}
	return false
}

// CancelPending ends every reservation not yet committed, as the device
// node does after a restart. Committed, unexpired leases are kept.
func (l *AttachLedger) CancelPending() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, r := range l.records {
		if r.State == AttachPending {
			l.endLocked(r)
			n++
		}
	}
	return n
}

func (l *AttachLedger) endLocked(r *AttachRecord) {
	r.State = AttachEnded
	l.unblockLocked(r.RequestID)
}

func (l *AttachLedger) unblockLocked(requestID string) {
	if ch, ok := l.pending[requestID]; ok {
		close(ch)
		delete(l.pending, requestID)
	}
}

// expired reports whether r's deadline has passed; an until_revoked record
// has none.
func (r *AttachRecord) expired(now time.Time) bool {
	return !r.UntilRevoked && !now.Before(r.ExpiresAt)
}
