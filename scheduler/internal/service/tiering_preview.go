package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// preview is the tiering status while tiering is off: it only reads the two roots and the queue,
// and shows the units on the fast root, why each is kept and the order in which tiering would
// retire them, so the operator can check the layout before enabling it. Nothing is moved.
func (t *tierer) preview(ctx context.Context) *domain.TierStatus {
	st := &domain.TierStatus{FastRoot: t.plan.Fast.Name, ColdRoot: t.plan.Cold.Name, SettleMin: int(t.plan.Settle / time.Minute),
		Mounts: len(t.plan.MountCommand) > 0, Serves: []string{}, Sources: []string{}, Holds: []domain.TierHold{}, Recent: []domain.ModelMove{},
		Preview: true}
	if t.plan.ColdPeer != nil {
		st.ColdPeer = t.plan.ColdPeer.Peer
	}
	t.fillUnits(ctx, st)
	return st
}

// unitViewTTL is how long the unit list of the status is reused: it needs a walk of both roots and
// a read of the job history, and the page asks for the status often.
const unitViewTTL = 10 * time.Second

// fillUnits puts the units on the fast root into the status, in both modes (tiering on or off), as
// the retire step sees them: why each is kept (a job needs it, a peer holds it for staging, keep
// names it, a file changed lately), its last use and the order the rest would be retired in; and the
// warnings. The result is kept for unitViewTTL, and one call at a time makes it.
func (t *tierer) fillUnits(ctx context.Context, st *domain.TierStatus) {
	t.vmu.Lock()
	defer t.vmu.Unlock()
	if t.vUnits == nil || time.Since(t.vAt) >= unitViewTTL {
		t.vUnits, t.vWarn, t.vErr = t.unitView(ctx)
		t.vAt = time.Now()
	}
	st.Units = append([]domain.TierPreviewUnit{}, t.vUnits...)
	st.Warnings = append([]string{}, t.vWarn...)
	st.PreviewError = t.vErr
}

// unitView lists the units on the fast root with their pins, last use and retire order.
func (t *tierer) unitView(ctx context.Context) (out []domain.TierPreviewUnit, warnings []string, errMsg string) {
	out = []domain.TierPreviewUnit{}
	fastFiles, err := t.mover.Files(ctx, t.plan.Fast.Path)
	if err != nil {
		return out, t.keepWarnings(ctx, nil, false), "the models on the fast disk could not be listed: " + errText(err)
	}
	units := domain.TierUnits(fastFiles)
	warnings = t.keepWarnings(ctx, units, true)
	pins := map[string]string{}
	if jobs, err := t.pinned(ctx, units); err == nil {
		for u := range jobs {
			pins[u] = "needed by a queued or running job"
		}
	}
	for u := range t.heldFast(units) {
		pins[u] = "held by a peer for staging"
	}
	held, _ := domain.TierNeeded(units, t.plan.Keep)
	for _, u := range held {
		pins[u.Rel] = "named in disk.tiering.keep"
	}
	onCold := map[string]bool{}
	coldKnown := false
	coldFiles, err := t.viewColdFiles(ctx)
	if err != nil {
		if t.plan.ColdPeer != nil { // a local cold root that cannot be read has its own warnings
			warnings = append(warnings, err.Error()+": on_cold is unknown (null) for every unit")
		}
	} else {
		coldKnown = true
		cold := filesByRel(coldFiles)
		for _, u := range units {
			all := len(u.Files) > 0
			for _, f := range u.Files {
				if c, ok := cold[f]; !ok || c.Size != u.Sizes[f] {
					all = false
				}
			}
			onCold[u.Rel] = all
		}
	}
	pinned := map[string]bool{}
	for k := range pins {
		pinned[k] = true
	}
	use := t.usage(ctx, units)
	now := t.now()
	cands, _ := domain.TierCandidates(units, pinned, use, now, t.plan.Settle)
	order := map[string]int{}
	for i, c := range cands {
		order[c.Rel] = i + 1
	}
	for _, u := range units {
		pu := domain.TierPreviewUnit{Rel: u.Rel, Bytes: u.Bytes, LastUse: u.Newest, LastFrom: "files", Pin: pins[u.Rel], RetireOrder: order[u.Rel]}
		if coldKnown {
			v := onCold[u.Rel]
			pu.OnCold = &v
		}
		if at, ok := use[u.Rel]; ok {
			pu.LastUse, pu.LastFrom = at, "job"
		}
		if pu.Pin == "" && order[u.Rel] == 0 {
			pu.Pin = fmt.Sprintf("changed in the last %d minutes", int(t.plan.Settle/time.Minute))
		}
		out = append(out, pu)
	}
	sortPreview(out)
	return out, warnings, ""
}

// sortPreview puts the units tiering would retire first at the top, then the ones it keeps.
func sortPreview(u []domain.TierPreviewUnit) {
	rank := func(x domain.TierPreviewUnit) int {
		if x.RetireOrder > 0 {
			return x.RetireOrder
		}
		return 1 << 30
	}
	for i := 1; i < len(u); i++ {
		for j := i; j > 0 && (rank(u[j]) < rank(u[j-1]) || rank(u[j]) == rank(u[j-1]) && u[j].Rel < u[j-1].Rel); j-- {
			u[j], u[j-1] = u[j-1], u[j]
		}
	}
}

// viewColdFiles lists what cold storage holds for the unit view: the cold root here, or what the
// cold peer's listing (GET /v1/tier/units) says its cold root holds. An error says why it could
// not be read ("cold storage on store could not be asked: ...").
func (t *tierer) viewColdFiles(ctx context.Context) ([]domain.TierFile, error) {
	cp := t.plan.ColdPeer
	if cp == nil {
		return t.localColdFiles(ctx)
	}
	if t.peers == nil {
		return nil, errors.New("cold storage on " + cp.Peer + " could not be asked: no line to the peer")
	}
	l, err := t.peers.TierUnits(ctx, cp.Peer)
	if err != nil {
		return nil, errors.New("cold storage on " + cp.Peer + " could not be asked: " + errText(err))
	}
	files, why := coldListing(l)
	if why != "" {
		return nil, errors.New("cold storage on " + cp.Peer + " " + why)
	}
	return files, nil
}

// localColdFiles lists cold storage on this machine; an error when it is on a peer.
func (t *tierer) localColdFiles(ctx context.Context) ([]domain.TierFile, error) {
	if t.plan.ColdPeer != nil {
		return nil, errors.New("cold storage is on a peer")
	}
	return t.mover.Files(ctx, t.plan.Cold.Path)
}
