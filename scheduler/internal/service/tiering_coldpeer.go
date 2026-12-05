package service

import (
	"context"
	"errors"
	"net/http"
	"time"

	"nexus/internal/domain"
)

// peerCold is cold storage on a peer (disk.tiering.cold): the peer's cold root is the first
// source a unit is staged from (a peer source), and a retire asks the peer to take the unit
// (an intake, tiering_intake.go): this machine reads the unit's sums from its fast root and sends
// them, the peer copies the unit with its own command and checks it against them, and only when
// the peer says it holds the unit, and no file of it changed meanwhile, does the fast copy go.
// The peer's limits (timeout, stall) end a copy; this side stops waiting when the peer answers
// that the move ended, when it no longer knows the move (it restarted), or when three questions
// in a row get no answer.
type peerCold struct {
	peerSource
}

func (p *peerCold) forRetire(context.Context) (coldPut, error) { return p.put, nil }

// peek lists what the peer's cold root holds (sizes from its listing); ok is false when the peer
// does not answer.
func (p *peerCold) peek(ctx context.Context) ([]domain.TierFile, bool) {
	if p.t.peers == nil {
		return nil, false
	}
	l, err := p.t.peers.TierUnits(ctx, p.cfg.Peer)
	if err != nil {
		return nil, false
	}
	out, why := coldListing(l)
	return out, why == ""
}

// coldListing is what a peer's listing says its cold root holds, file by file with sizes; why
// says why it says nothing (the peer serves no cold root, or its volume is not mounted).
func coldListing(l domain.TierListing) ([]domain.TierFile, string) {
	if why, down := l.Unavailable["cold"]; down {
		return nil, "is unavailable: " + why
	}
	units, ok := l.Units["cold"]
	if !ok {
		return nil, "is not served (its disk.tiering.serve does not name cold)"
	}
	out := []domain.TierFile{}
	for _, u := range units {
		for _, f := range u.Files {
			out = append(out, domain.TierFile{Rel: f, Size: u.Sizes[f]})
		}
	}
	return out, ""
}

// dropLeftovers does nothing: the peer removes its own unfinished copies.
func (p *peerCold) dropLeftovers(context.Context, []domain.TierFile) {}

func (p *peerCold) put(ctx context.Context, u domain.TierUnit, fast map[string]domain.TierFile, progress func(int64)) (skipped, abort string) {
	t, peer := p.t, p.cfg.Peer
	if t.peers == nil {
		return peer + " cannot be asked: no line to the peer", domain.CodeDiskUnavailable
	}
	fp := t.plan.Fast.Path
	sums, err := t.mover.Sums(ctx, fp, u.Files)
	if err != nil {
		return "the fast copy could not be read: " + errText(err), ""
	}
	nocow, _ := t.mover.NoCowDirs(ctx, fp, unitDirs(u))
	in, err := t.peers.TierIntake(ctx, peer, domain.TierIntakeRequest{Root: "cold", Unit: u.Rel, Files: sums, NoCow: nocow})
	if err != nil {
		var refusal *domain.PeerRefusal
		if errors.As(err, &refusal) && refusal.Status == http.StatusForbidden {
			return peer + " does not take retires from this machine (its disk.tiering.accept_into and peers.accept_workers_from): " + refusal.Message, ""
		}
		if errors.As(err, &refusal) {
			return peer + " refused the unit: " + refusal.Message, ""
		}
		return peer + " cannot be asked: " + errText(err), domain.CodeDiskUnavailable
	}
	tick := time.NewTicker(t.poll) // as often as the progress of a copy is read
	defer tick.Stop()
	fails := 0
	for !in.Final() {
		select {
		case <-ctx.Done():
			p.cancelIntake(ctx, in.ID)
			return "stopped", ""
		case <-tick.C:
		}
		got, err := t.peers.TierIntakeStatus(ctx, peer, in.ID)
		switch {
		case errors.Is(err, domain.ErrNotFound):
			return peer + " no longer knows the move (it restarted), so the unit stays", ""
		case err != nil:
			if fails++; fails >= 3 {
				p.cancelIntake(ctx, in.ID)
				return peer + " stopped answering during the move, so the unit stays", ""
			}
			continue
		}
		fails = 0
		in = got
		if progress != nil {
			progress(in.DoneBytes)
		}
	}
	switch in.State {
	case domain.IntakeDone:
	case domain.IntakeRefused:
		if in.Code == domain.CodeDiskUnavailable {
			return peer + ": " + in.Detail, domain.CodeDiskUnavailable
		}
		return peer + ": " + in.Detail, ""
	default:
		return peer + ": " + in.Detail, ""
	}
	// the peer holds the unit as it was read; a file that changed since stays here
	now, err := t.mover.Files(ctx, fp)
	if err != nil {
		return "the fast disk could not be listed after the move: " + errText(err), ""
	}
	by := filesByRel(now)
	for _, r := range u.Files {
		was, is := fast[r], by[r]
		if is.Rel == "" || is.Size != was.Size || !is.Mtime.Equal(was.Mtime) || is.Link != was.Link {
			return "a file of it changed while " + peer + " copied it, so it stays on the fast disk", ""
		}
	}
	return "", ""
}

// cancelIntake tells the peer to stop a move, as far as it can be told.
func (p *peerCold) cancelIntake(ctx context.Context, id string) {
	c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	_ = p.t.peers.TierIntakeCancel(c, p.cfg.Peer, id)
}
