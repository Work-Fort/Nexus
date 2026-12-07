package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// The source side of a peer source (README, "Tiering"): a daemon that lists the units of the
// roots it serves, their manifests and sums, and holds a unit while a peer copies it. It only
// reads. The address check is the API's (peers.accept_workers_from).

// maxServeSums is the most files one sums call may name.
const maxServeSums = 20000

// heldUnit is a unit a peer asked to keep; it lapses when its heartbeats stop.
type heldUnit struct {
	hold    domain.TierHold
	expires time.Time
}

// serveRoot is the path of a root this daemon serves ("cold" or "fast").
func (t *tierer) serveRoot(name string) (string, error) {
	if !t.on() {
		return "", &domain.ValidationError{Problems: []string{"tiering: this machine does not move models (disk.tiering is off)"}}
	}
	for _, r := range t.plan.Serve {
		if r == name {
			if name == "cold" {
				return t.plan.Cold.Path, nil
			}
			return t.plan.Fast.Path, nil
		}
	}
	return "", &domain.ValidationError{Problems: []string{"tiering: this machine does not serve its " + name + " root (disk.tiering.serve)"}}
}

// ServesModels reports whether peers may read models here.
func (t *tierer) servesModels() bool { return t.on() && len(t.plan.Serve) > 0 }

func (t *tierer) listing(ctx context.Context) (*domain.TierListing, error) {
	l := &domain.TierListing{Roots: map[string]string{}, Units: map[string][]domain.TierUnit{}}
	for _, name := range t.plan.Serve {
		p, err := t.serveRoot(name)
		if err != nil {
			return nil, err
		}
		// a root whose volume is not mounted is said to be so, never listed as empty (no mount
		// command runs on a peer's behalf)
		v := t.plan.FastVol
		if name == "cold" {
			v = t.plan.ColdVol
		}
		if _, code, _ := t.free(ctx, v); code == domain.CodeDiskUnavailable {
			if l.Unavailable == nil {
				l.Unavailable = map[string]string{}
			}
			l.Roots[name], l.Units[name], l.Unavailable[name] = p, []domain.TierUnit{}, "its volume is not mounted"
			continue
		}
		files, err := t.mover.Files(ctx, p)
		if err != nil {
			return nil, err
		}
		l.Roots[name] = p
		l.Units[name] = domain.TierUnits(files)
	}
	return l, nil
}

// TierListing is what this daemon serves.
func (t *tierer) TierListing(ctx context.Context) (*domain.TierListing, error) {
	if !t.servesModels() {
		return nil, &domain.ValidationError{Problems: []string{"tiering: this machine serves no models (disk.tiering.serve is empty)"}}
	}
	return t.listing(ctx)
}

// TierManifest reads the manifest of a model on a served root.
func (t *tierer) TierManifest(ctx context.Context, root, model string) ([]byte, bool, error) {
	p, err := t.serveRoot(root)
	if err != nil {
		return nil, false, err
	}
	if model == "" || strings.ContainsAny(model, "/\x00") || model == "." || model == ".." {
		return nil, false, &domain.ValidationError{Problems: []string{"model: a top-level name"}}
	}
	return t.mover.ReadFile(ctx, path.Join(p, domain.ManifestName(model)))
}

// TierSums reads files of a served root for a peer: only files the root lists, never another path.
func (t *tierer) TierSums(ctx context.Context, root string, rels []string) ([]domain.TierSum, error) {
	p, err := t.serveRoot(root)
	if err != nil {
		return nil, err
	}
	if len(rels) == 0 || len(rels) > maxServeSums {
		return nil, &domain.ValidationError{Problems: []string{fmt.Sprintf("files: from 1 to %d paths", maxServeSums)}}
	}
	files, err := t.mover.Files(ctx, p)
	if err != nil {
		return nil, err
	}
	have := filesByRel(files)
	for _, r := range rels {
		if _, ok := have[r]; !ok {
			return nil, &domain.ValidationError{Problems: []string{"files: " + r + " is not a file of this root"}}
		}
	}
	return t.mover.Sums(ctx, p, rels)
}

func newHoldID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "h" + hex.EncodeToString(b)
}

// TierHold keeps a unit of a served root for a peer: it is not retired while the hold lives.
func (t *tierer) TierHold(ctx context.Context, root, unit, peer string) (*domain.TierHold, error) {
	p, err := t.serveRoot(root)
	if err != nil {
		return nil, err
	}
	files, err := t.mover.Files(ctx, p)
	if err != nil {
		return nil, err
	}
	// by its name: a peer may name a loose file of a model folder whose variants it has, and
	// this root has not (a cold root holds only what was retired to it)
	if _, ok := domain.TierUnitNamed(files, unit); !ok {
		return nil, domain.ErrNotFound
	}
	now := t.now()
	h := domain.TierHold{ID: newHoldID(), Unit: unit, Root: root, Peer: peer, Since: now.UTC(), TTLS: int(t.holdTTL / time.Second)}
	t.hmu.Lock()
	t.sweepHolds(now)
	t.holds[h.ID] = &heldUnit{hold: h, expires: now.Add(t.holdTTL)}
	t.hmu.Unlock()
	t.log.Info("a peer holds a unit for staging", "unit", unit, "root", root, "peer", peer)
	return &h, nil
}

// TierBeat renews a hold; ErrNotFound when it has lapsed or was released.
func (t *tierer) TierBeat(_ context.Context, id string) (*domain.TierHold, error) {
	now := t.now()
	t.hmu.Lock()
	defer t.hmu.Unlock()
	t.sweepHolds(now)
	h, ok := t.holds[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	h.expires = now.Add(t.holdTTL)
	out := h.hold
	return &out, nil
}

// TierRelease ends a hold; one that is gone is not an error.
func (t *tierer) TierRelease(_ context.Context, id string) {
	t.hmu.Lock()
	defer t.hmu.Unlock()
	if h, ok := t.holds[id]; ok {
		t.log.Info("a hold was released", "unit", h.hold.Unit, "peer", h.hold.Peer)
		delete(t.holds, id)
	}
}

// sweepHolds drops the holds whose heartbeats stopped (hmu held).
func (t *tierer) sweepHolds(now time.Time) {
	for id, h := range t.holds {
		if !now.Before(h.expires) {
			t.log.Warn("a hold lapsed: its peer stopped renewing it", "unit", h.hold.Unit, "peer", h.hold.Peer)
			delete(t.holds, id)
		}
	}
}

// heldList is the live holds, oldest first, for the Disk status.
func (t *tierer) heldList() []domain.TierHold {
	t.hmu.Lock()
	defer t.hmu.Unlock()
	t.sweepHolds(t.now())
	out := []domain.TierHold{}
	for _, h := range t.holds {
		out = append(out, h.hold)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Since.Before(out[j].Since) })
	return out
}

// heldFast is the units among units (those of the fast root) that a peer holds: the ones that
// hold a file of a held unit, since a peer names a unit as its own fast root makes it.
func (t *tierer) heldFast(units []domain.TierUnit) map[string]bool {
	var names []string
	for _, h := range t.heldList() {
		if h.Root == "fast" {
			names = append(names, h.Unit)
		}
	}
	m := map[string]bool{}
	found, _ := domain.TierNeeded(units, names)
	for _, u := range found {
		m[u.Rel] = true
	}
	return m
}

// The Service's calls are the tierer's.
func (s *Service) TierListing(ctx context.Context) (*domain.TierListing, error) {
	return s.runner.tier.TierListing(ctx)
}
func (s *Service) TierManifest(ctx context.Context, root, model string) ([]byte, bool, error) {
	return s.runner.tier.TierManifest(ctx, root, model)
}
func (s *Service) TierSums(ctx context.Context, root string, rels []string) ([]domain.TierSum, error) {
	return s.runner.tier.TierSums(ctx, root, rels)
}
func (s *Service) TierHold(ctx context.Context, root, unit, peer string) (*domain.TierHold, error) {
	return s.runner.tier.TierHold(ctx, root, unit, peer)
}
func (s *Service) TierBeat(ctx context.Context, id string) (*domain.TierHold, error) {
	return s.runner.tier.TierBeat(ctx, id)
}
func (s *Service) TierRelease(ctx context.Context, id string) { s.runner.tier.TierRelease(ctx, id) }
