package service

import (
	"context"
	"fmt"
	"time"

	"nexus/internal/domain"
)

// preview is the tiering status while tiering is off: it only reads the two roots and the queue,
// and shows the units on the fast root, why each is kept and the order in which tiering would
// retire them, so the operator can check the layout before enabling it. Nothing is moved.
func (t *tierer) preview(ctx context.Context) *domain.TierStatus {
	st := &domain.TierStatus{FastRoot: t.plan.Fast.Name, ColdRoot: t.plan.Cold.Name, SettleMin: int(t.plan.Settle / time.Minute),
		Mounts: len(t.plan.MountCommand) > 0, Serves: []string{}, Sources: []string{}, Holds: []domain.TierHold{}, Recent: []domain.ModelMove{},
		Preview: true, Units: []domain.TierPreviewUnit{}, Warnings: []string{}}
	fastFiles, err := t.mover.Files(ctx, t.plan.Fast.Path)
	if err != nil {
		st.PreviewError = "the models on the fast disk could not be listed: " + errText(err)
		return st
	}
	units := domain.TierUnits(fastFiles)
	st.Warnings = t.keepWarnings(ctx, units, true)
	pins := map[string]string{}
	if jobs, err := t.pinned(ctx, units); err == nil {
		for u := range jobs {
			pins[u] = "needed by a queued or running job"
		}
	}
	held, _ := domain.TierNeeded(units, t.plan.Keep)
	for _, u := range held {
		pins[u.Rel] = "named in disk.tiering.keep"
	}
	onCold := map[string]bool{}
	if coldFiles, err := t.mover.Files(ctx, t.plan.Cold.Path); err == nil {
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
		pu := domain.TierPreviewUnit{Rel: u.Rel, Bytes: u.Bytes, LastUse: u.Newest, LastFrom: "files", Pin: pins[u.Rel], RetireOrder: order[u.Rel], OnCold: onCold[u.Rel]}
		if at, ok := use[u.Rel]; ok {
			pu.LastUse, pu.LastFrom = at, "job"
		}
		if pu.Pin == "" && order[u.Rel] == 0 {
			pu.Pin = fmt.Sprintf("changed in the last %d minutes", int(t.plan.Settle/time.Minute))
		}
		st.Units = append(st.Units, pu)
	}
	sortPreview(st.Units)
	return st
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
