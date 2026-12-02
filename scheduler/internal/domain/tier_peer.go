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
}
