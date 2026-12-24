package domain

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// The placement brain (README, "Placing a job" and "Cluster: a head and members"): one way to
// rank machines for a job from their claims answers, used by the client's --place and by a
// cluster head's placement loop.

// PlaceCandidate is one machine's answer for the job to place (View, with View.Job set), or
// why it cannot take part (Err: it does not answer, or it refuses the job; Refused says the
// second).
type PlaceCandidate struct {
	Name    string
	View    *ClaimsView
	Err     error
	Refused bool
}

// PlaceChoice is one ranked machine: its index among the candidates, whether the job fits
// there now, and what it has, in words.
type PlaceChoice struct {
	Index   int
	FitsNow bool
	// Affinity: the machine keeps a workspace of the build's profile and repository.
	Affinity bool
	Reason   string
	tier     int
	penalty  int
	free     float64
	pending  int
}

// PlaceMode says how strict "fits now" is. The client's --place (PlaceLoose) lets a job queue
// behind others; a cluster head (PlaceNow) offers a job only to a machine that would start it
// at once: no pending job in its lane, and for a main-lane job a free main lane. PlaceAged is
// a head's mode for a job that has waited past cluster.aged_min, so that a member whose lane
// never empties (direct submissions) does not starve it: its claim must fit now, as with
// PlaceNow, but it may queue behind the member's pending jobs and its main job, where the
// member's own order (priority, then age) decides.
type PlaceMode int

const (
	PlaceLoose PlaceMode = iota
	PlaceNow
	PlaceAged
)

// RankPlacement orders the candidates that answered, best first, and lists the others with
// why they were left out. A machine where the job fits now comes first (its claim within the
// room of its pool, kept workspaces counted free; for a build a free slot and no quiet job
// holding builds; a queue neither paused nor halted, where a halt of the model server only holds a main-lane job); among those one that keeps a workspace
// for the build comes first, then the most room, then the fewest pending jobs in the job's
// lane, then the order of the list. A machine without a memory block has no known room: it
// comes after those where the job fits and before those where it would wait.
func RankPlacement(cands []PlaceCandidate, mode PlaceMode) (ranked []PlaceChoice, skipped []string) {
	for i, c := range cands {
		if c.Err != nil || c.View == nil || c.View.Job == nil {
			why := "down: "
			if c.Refused {
				why = "refuses the job: "
			}
			text := "no answer"
			if c.Err != nil {
				text = strings.Join(strings.Fields(c.Err.Error()), " ")
			}
			skipped = append(skipped, c.Name+" ("+why+text+")")
			continue
		}
		ranked = append(ranked, rate(i, c.View, mode))
	}
	sort.SliceStable(ranked, func(a, b int) bool {
		x, y := ranked[a], ranked[b]
		switch {
		case x.tier != y.tier:
			return x.tier < y.tier
		case x.penalty != y.penalty:
			return x.penalty < y.penalty
		case x.Affinity != y.Affinity:
			return x.Affinity
		case x.free != y.free:
			return x.free > y.free
		case x.pending != y.pending:
			return x.pending < y.pending
		}
		return x.Index < y.Index
	})
	return ranked, skipped
}

// rate scores one machine's answer for its job.
func rate(i int, v *ClaimsView, mode PlaceMode) PlaceChoice {
	j := v.Job
	s := PlaceChoice{Index: i, free: -1, pending: v.Pending[j.Lane], Affinity: j.KeptWorkspace}
	var parts, waits []string
	var room *PoolRoom
	switch j.Pool {
	case "models":
		room = v.Models
	case "builds":
		room = v.Builds
	}
	switch {
	case j.Pool == "":
		// a background job claims nothing
	case v.Memory == nil:
		s.tier = 1
		parts = append(parts, "no memory block, so its room is unknown")
	case room != nil:
		s.free = room.FreeGiB
		parts = append(parts, fmt.Sprintf("%s GiB free in %s (claims %s)", GiBText(room.FreeGiB), j.Pool, GiBText(j.GiB)))
		if room.FreeGiB < j.GiB {
			waits = append(waits, "not enough room")
		}
	}
	if j.Lane == LaneBuild {
		parts = append(parts, fmt.Sprintf("%d of %d build slots in use", v.BuildsRunning, v.BuildSlots))
		if v.BuildsRunning >= v.BuildSlots {
			waits = append(waits, "every build slot in use")
		}
		if v.QuietHold {
			waits = append(waits, v.BuildsHeld+" holds builds")
		}
		if j.KeptWorkspace {
			parts = append(parts, "keeps a workspace of it")
		}
	}
	parts = append(parts, fmt.Sprintf("%d pending in the %s lane", s.pending, j.Lane))
	switch {
	case mode == PlaceNow:
		if s.pending > 0 {
			waits = append(waits, "jobs wait in its "+j.Lane+" lane")
		}
		if j.Lane == LaneMain && v.MainBusy != "" {
			waits = append(waits, "main lane busy ("+v.MainBusy+")")
		}
	case mode == PlaceAged && (s.pending > 0 || (j.Lane == LaneMain && v.MainBusy != "")):
		parts = append(parts, "waited long: it queues there in the member's order")
	}
	if v.Held != "" {
		waits = append(waits, v.Held)
	}
	if v.Paused {
		waits = append(waits, "queue paused")
	}
	if v.Halted != "" && (j.Lane == LaneMain || HaltHoldsAllLanes(v.Halted)) {
		// a halt of the model server holds only the member's main lane
		waits = append(waits, "queue halted ("+v.Halted+")")
	}
	if v.Schedule != nil {
		admitted, penalty, _, taintReason := EvaluateTaints(*v.Schedule, j.Tolerations)
		if ok, why := CloudBrokerAdmits(*v.Schedule, j.HostNetwork); !ok {
			admitted = false
			taintReason = strings.Trim(taintReason+"; "+why, "; ")
		}
		if ok, why := LocalWorkloadsAdmits(*v.Schedule, j.Cloud); !ok {
			admitted = false
			taintReason = strings.Trim(taintReason+"; "+why, "; ")
		}
		s.penalty = penalty
		if !admitted && taintReason != "" {
			waits = append(waits, taintReason)
		} else if penalty > 0 {
			parts = append(parts, fmt.Sprintf("taint penalty %d", penalty))
		}
	}
	if len(waits) > 0 {
		s.tier = 2
		parts = append(parts, strings.Join(waits, ", "))
	}
	s.FitsNow = s.tier != 2
	s.Reason = strings.Join(parts, ", ")
	return s
}

// GiBText writes a number of GiB with at most one decimal.
func GiBText(v float64) string {
	return strconv.FormatFloat(float64(int64(v*10+0.5))/10, 'f', -1, 64)
}
