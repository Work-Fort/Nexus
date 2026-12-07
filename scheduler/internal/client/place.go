package client

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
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

// Choose picks the machine for the job from the candidates' answers (domain.RankPlacement, as
// a cluster head ranks members): the best where it fits now, or when it fits nowhere the best
// of the rest, where it waits.
func Choose(cands []Candidate) (Placement, error) {
	pc := make([]domain.PlaceCandidate, len(cands))
	for i, c := range cands {
		pc[i] = domain.PlaceCandidate{Name: c.Machine.Name, View: c.View, Err: c.Err}
		if ae := (*APIError)(nil); errors.As(c.Err, &ae) {
			pc[i].Refused = true
		}
	}
	ranked, skipped := domain.RankPlacement(pc, domain.PlaceLoose)
	if len(ranked) == 0 {
		return Placement{}, errors.New("no machine can take the job: " + strings.Join(skipped, "; "))
	}
	best := ranked[0]
	return Placement{Machine: cands[best.Index].Machine, FitsNow: best.FitsNow, Reason: best.Reason, Skipped: skipped}, nil
}

// Place asks the machines of ms about the job doc and chooses one (see Choose).
func Place(ctx context.Context, ms []Machine, doc []byte) (Placement, error) {
	if len(ms) == 0 {
		return Placement{}, errors.New("--place needs machines.yaml listing the machines to choose from (see nexus machines)")
	}
	return Choose(Gather(ctx, ms, doc))
}
