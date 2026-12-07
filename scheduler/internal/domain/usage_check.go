package domain

import (
	"fmt"
	"sort"
)

// CheckUsageTiling says whether intervals tile their lanes: in each lane (machine, lane,
// slot) every interval has a positive length, each starts exactly where the one before it
// ended, and only the last may be open. It returns the first fault found.
func CheckUsageTiling(rows []UsageInterval) error {
	byLane := map[UsageLane][]UsageInterval{}
	for _, r := range rows {
		byLane[r.LaneKey()] = append(byLane[r.LaneKey()], r)
	}
	lanes := make([]UsageLane, 0, len(byLane))
	for l := range byLane {
		lanes = append(lanes, l)
	}
	sort.Slice(lanes, func(i, j int) bool {
		a, b := lanes[i], lanes[j]
		if a.Machine != b.Machine {
			return a.Machine < b.Machine
		}
		if a.Lane != b.Lane {
			return a.Lane < b.Lane
		}
		return a.Slot < b.Slot
	})
	for _, l := range lanes {
		ivs := byLane[l]
		sort.SliceStable(ivs, func(i, j int) bool { return ivs[i].StartMS < ivs[j].StartMS })
		for i, iv := range ivs {
			where := fmt.Sprintf("%s lane %s/%d, %s interval %d", l.Machine, l.Lane, l.Slot, iv.Kind, iv.ID)
			if iv.EndMS == nil {
				if i != len(ivs)-1 {
					return fmt.Errorf("%s: open but not the last", where)
				}
			} else if *iv.EndMS <= iv.StartMS {
				return fmt.Errorf("%s: ends at %d, not after its start %d", where, *iv.EndMS, iv.StartMS)
			}
			if i == 0 {
				continue
			}
			prev := ivs[i-1]
			switch {
			case prev.EndMS == nil:
			case *prev.EndMS > iv.StartMS:
				return fmt.Errorf("%s: starts at %d, before the interval %d before it ends at %d (overlap)", where, iv.StartMS, prev.ID, *prev.EndMS)
			case *prev.EndMS < iv.StartMS:
				return fmt.Errorf("%s: starts at %d, after the interval %d before it ended at %d (gap)", where, iv.StartMS, prev.ID, *prev.EndMS)
			}
		}
	}
	return nil
}
