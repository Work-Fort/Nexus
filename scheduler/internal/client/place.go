package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"

	"nexus/internal/domain"
)

// Placing a job (README, "Placing a job"): the client asks every candidate machine what the
// job would claim there and how much room it has (POST /v1/claims, which also checks the job
// as a submit would), and submits it to the machine with the most room for it. Two clients
// that place at once may pick the same machine: the job then waits there, as any job does.

// Candidate is one machine's answer for the job to place: its claims view, or why it cannot
// take part (it does not answer, or it refuses the job).
type Candidate struct {
	Machine Machine
	View    *domain.ClaimsView
	Err     error
}

// Gather asks every machine of ms, in parallel, what the job doc would claim there and what
// room it has. Results keep the order of ms.
func Gather(ctx context.Context, ms []Machine, doc []byte) []Candidate {
	out := make([]Candidate, len(ms))
	var wg sync.WaitGroup
	for i, mc := range ms {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i].Machine = mc
			b, err := New(mc.URL).Ask(ctx, "/v1/claims", doc)
			if err != nil {
				out[i].Err = err
				return
			}
			var v domain.ClaimsView
			if json.Unmarshal(b, &v) != nil || v.Job == nil {
				out[i].Err = errors.New("its answer is not understood (a daemon from before placement?)")
				return
			}
			out[i].View = &v
		}()
	}
	wg.Wait()
	return out
}

// Placement is the machine a job goes to and why.
type Placement struct {
	Machine Machine
	// FitsNow is false when no machine has room for the job now: it is placed on the best
	// one anyway and waits there.
	FitsNow bool
	// Reason says, in words, what the chosen machine has ("40 GiB free in builds (claims
	// 24), 1 of 2 build slots in use").
	Reason string
	// Skipped names the machines left out, each with why.
	Skipped []string
}

// Message is the line the command line prints and MCP returns.
func (p Placement) Message() string {
	name := p.Machine.Name
	if name == "" {
		name = p.Machine.URL
	}
	s := "placed on " + name + ": " + p.Reason
	if !p.FitsNow {
		s = "nothing has room for it now; " + s + "; it waits there"
	}
	if len(p.Skipped) > 0 {
		s += " (left out: " + strings.Join(p.Skipped, "; ") + ")"
	}
	return s
}

// score is what Choose ranks one candidate by.
type score struct {
	i       int
	tier    int     // 0: fits now, 1: room unknown (no memory block), 2: waits
	free    float64 // the room in the job's pool (-1: unknown)
	pending int     // the pending jobs of the job's lane
	why     string
}

// Choose picks the machine for the job from the candidates' answers: one where it fits now
// (its claim within the room of its pool, kept workspaces counted free; for a build also a
// free slot and no quiet job holding builds; and a queue neither paused nor halted), the
// most room first, then the fewest pending jobs in the job's lane, then the order of the
// list. A machine without a memory block has no known room: it comes after those where the
// job fits and before those where it would wait. When it fits nowhere, the best of the rest.
func Choose(cands []Candidate) (Placement, error) {
	var scores []score
	var skipped []string
	for i, c := range cands {
		if c.Err != nil {
			why := "down: "
			if ae := (*APIError)(nil); errors.As(c.Err, &ae) {
				why = "refuses the job: "
			}
			skipped = append(skipped, c.Machine.Name+" ("+why+Down(c.Err)+")")
			continue
		}
		scores = append(scores, rate(i, c.View))
	}
	if len(scores) == 0 {
		return Placement{}, errors.New("no machine can take the job: " + strings.Join(skipped, "; "))
	}
	sort.SliceStable(scores, func(a, b int) bool {
		x, y := scores[a], scores[b]
		switch {
		case x.tier != y.tier:
			return x.tier < y.tier
		case x.free != y.free:
			return x.free > y.free
		case x.pending != y.pending:
			return x.pending < y.pending
		}
		return x.i < y.i
	})
	best := scores[0]
	return Placement{Machine: cands[best.i].Machine, FitsNow: best.tier != 2, Reason: best.why, Skipped: skipped}, nil
}

// rate scores one machine's answer for its job.
func rate(i int, v *domain.ClaimsView) score {
	j := v.Job
	s := score{i: i, free: -1, pending: v.Pending[j.Lane]}
	var parts, waits []string
	var room *domain.PoolRoom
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
		parts = append(parts, fmt.Sprintf("%s GiB free in %s (claims %s)", gib(room.FreeGiB), j.Pool, gib(j.GiB)))
		if room.FreeGiB < j.GiB {
			waits = append(waits, "not enough room")
		}
	}
	if j.Lane == domain.LaneBuild {
		parts = append(parts, fmt.Sprintf("%d of %d build slots in use", v.BuildsRunning, v.BuildSlots))
		if v.BuildsRunning >= v.BuildSlots {
			waits = append(waits, "every build slot in use")
		}
		if v.QuietHold {
			waits = append(waits, v.BuildsHeld+" holds builds")
		}
	}
	parts = append(parts, fmt.Sprintf("%d pending in the %s lane", s.pending, j.Lane))
	if v.Paused {
		waits = append(waits, "queue paused")
	}
	if v.Halted != "" {
		waits = append(waits, "queue halted ("+v.Halted+")")
	}
	if len(waits) > 0 {
		s.tier = 2
		parts = append(parts, strings.Join(waits, ", "))
	}
	s.why = strings.Join(parts, ", ")
	return s
}

// gib writes a number of GiB with at most one decimal.
func gib(v float64) string {
	return strconv.FormatFloat(float64(int64(v*10+0.5))/10, 'f', -1, 64)
}

// Place asks the machines of ms about the job doc and chooses one (see Choose).
func Place(ctx context.Context, ms []Machine, doc []byte) (Placement, error) {
	if len(ms) == 0 {
		return Placement{}, errors.New("--place needs machines.yaml listing the machines to choose from (see nexus machines)")
	}
	return Choose(Gather(ctx, ms, doc))
}
