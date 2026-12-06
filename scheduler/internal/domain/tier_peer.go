package domain

import (
	"context"
	"time"
)

// TierHold is a unit a peer has asked this daemon to keep while it copies it: it is not retired
// until the hold is released or its heartbeats stop. The hold is read-only for the peer: a peer
// never writes here.
type TierHold struct {
	ID    string    `json:"id"`
	Unit  string    `json:"unit"`
	Root  string    `json:"root"` // "cold" or "fast"
	Peer  string    `json:"peer"` // the address the request came from
	Since time.Time `json:"since"`
	TTLS  int       `json:"ttl_s"`
}

// TierListing is what a daemon tells a peer it holds: the absolute path of each root it serves
// and the units under each (by the unit rule).
type TierListing struct {
	Roots map[string]string     `json:"roots"`
	Units map[string][]TierUnit `json:"units"`
	// Unavailable names the served roots whose volume is not mounted, with why: such a root
	// lists no units, and that is not "it has none".
	Unavailable map[string]string `json:"unavailable,omitempty"`
}

// TierPeers is the destination's side of a peer source: calls to the peer's daemon over the
// control path (a name of peers.list). Everything here only reads, except the hold, which
// pins a unit in memory.
type TierPeers interface {
	// TierUnits lists what the peer serves.
	TierUnits(ctx context.Context, peer string) (TierListing, error)
	// TierManifest reads the peer's manifest of a model on its cold root; ok is false when it has none.
	TierManifest(ctx context.Context, peer, root, model string) (data []byte, ok bool, err error)
	// TierSums asks the peer for the sizes and sha256 of files of a root (the peer reads them).
	TierSums(ctx context.Context, peer, root string, rels []string) ([]TierSum, error)
	// TierHold asks the peer to keep a unit; TierBeat renews the hold (ErrNotFound when it is
	// gone) and TierRelease ends it.
	TierHold(ctx context.Context, peer, root, unit string) (TierHold, error)
	TierBeat(ctx context.Context, peer, id string) error
	TierRelease(ctx context.Context, peer, id string) error
	// TierIntake asks the peer to take a unit of this machine's fast root into its cold root
	// (the retire to cold storage on a peer); TierIntakeStatus asks how it stands (ErrNotFound
	// when the peer no longer knows it) and TierIntakeCancel ends it.
	TierIntake(ctx context.Context, peer string, req TierIntakeRequest) (TierIntake, error)
	TierIntakeStatus(ctx context.Context, peer, id string) (TierIntake, error)
	TierIntakeCancel(ctx context.Context, peer, id string) error
}

// TierIntakeRequest is what a machine whose cold storage is on a peer sends to have it take a
// unit: the unit of its fast root, each file's size and sha256 (or link target) as the sender
// read them, and the directories that have the no-copy-on-write attribute there. The peer
// copies the files itself and checks its copy against these sums.
type TierIntakeRequest struct {
	Root  string    `json:"root"` // where the unit goes on the peer: "cold"
	Unit  string    `json:"unit"`
	Files []TierSum `json:"files"`
	NoCow []string  `json:"nocow,omitempty"`
}

// The states of an intake.
const (
	IntakeChecking  = "checking"  // what cold storage has of the unit is compared
	IntakeCopying   = "copying"   // the copy command runs
	IntakeDone      = "done"      // cold storage holds the unit, checked
	IntakeRefused   = "refused"   // it was not taken (Code and Detail say why); nothing changed
	IntakeFailed    = "failed"    // the copy or its check failed; nothing of it is kept
	IntakeCancelled = "cancelled" // the sender cancelled it, or stopped asking
)

// Codes of a refused intake, besides disk_low and disk_unavailable.
const (
	IntakeBusy    = "busy"    // this daemon is moving models: it takes one move at a time
	IntakeDiffers = "differs" // cold storage has a different copy, which is never replaced
)

// TierIntake is one unit a peer asked this daemon to take into its cold root, as both sides see it.
type TierIntake struct {
	ID      string `json:"id"`
	Peer    string `json:"peer"` // the name of accept_into that asked
	Unit    string `json:"unit"`
	State   string `json:"state"`
	Already bool   `json:"already,omitempty"` // done: cold storage had every file, nothing was copied
	// CopiedBytes is set when the intake is done: the bytes copied (0 when Already).
	CopiedBytes *int64    `json:"copied_bytes,omitempty"`
	DoneBytes   int64     `json:"done_bytes"`
	TotalBytes  int64     `json:"total_bytes"`
	Code        string    `json:"code,omitempty"`
	Detail      string    `json:"detail,omitempty"`
	Since       time.Time `json:"since"`
}

// Final reports whether the intake has ended.
func (i TierIntake) Final() bool {
	switch i.State {
	case IntakeDone, IntakeRefused, IntakeFailed, IntakeCancelled:
		return true
	}
	return false
}
