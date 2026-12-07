package service

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// The cold side of cold storage on a peer (README, "Cold storage on a peer"): a peer of
// disk.tiering.accept_into asks this daemon to take a unit of its fast root into the cold root
// here. This daemon copies it with the entry's command (the peer serves its fast root and holds
// the unit while it is copied, as for a stage-in), checks the copy against the sums the peer
// sent, never against what the command says, and records it in the manifest. Only then does the
// peer remove its own copy. One move at a time: while this daemon moves models an intake is
// refused as busy at once, so two machines whose cold storage is on each other never wait on
// each other. An intake lives in memory; the peer asks how it stands every few seconds, and one
// it stopped asking about for two minutes is cancelled.

var (
	errIntakeNotPolled = errors.New("the peer stopped asking how the move stands")
	errIntakeCancelled = errors.New("the peer cancelled the move")
)

// intakeKeep is how long an intake that ended stays known, for the peer's last question.
const intakeKeep = 10 * time.Minute

// intakeRun is one intake while it runs and for a while after.
type intakeRun struct {
	in     domain.TierIntake
	cancel context.CancelCauseFunc
	polled time.Time
	ended  time.Time
}

// setLife gives the intakes the daemon's lifetime: they end when ctx ends.
func (t *tierer) setLife(ctx context.Context) {
	t.imu.Lock()
	t.life = ctx
	t.imu.Unlock()
}

// waitIntakes waits for the intakes that run to end.
func (t *tierer) waitIntakes() { t.iwg.Wait() }

func (t *tierer) acceptFrom(peer string) (domain.TierIntakeCfg, bool) {
	for _, a := range t.plan.AcceptInto {
		if a.Peer == peer {
			return a, true
		}
	}
	return domain.TierIntakeCfg{}, false
}

// intakeUnit checks what a peer sent: one unit of the files listed, each a plain path with its
// sums, and no-copy-on-write directories of the unit's own.
func intakeUnit(req domain.TierIntakeRequest) (domain.TierUnit, error) {
	bad := func(s string) (domain.TierUnit, error) {
		return domain.TierUnit{}, &domain.ValidationError{Problems: []string{s}}
	}
	if req.Root != "cold" {
		return bad("root: only cold, the cold root here, takes a peer's units")
	}
	if len(req.Files) == 0 || len(req.Files) > maxServeSums {
		return bad(fmt.Sprintf("files: from 1 to %d files", maxServeSums))
	}
	seen := map[string]bool{}
	files := make([]domain.TierFile, 0, len(req.Files))
	for _, f := range req.Files {
		hidden := false
		for _, part := range strings.Split(f.Rel, "/") {
			hidden = hidden || strings.HasPrefix(part, ".")
		}
		switch {
		case !domain.ValidTierRel(f.Rel) || hidden:
			return bad("files: " + f.Rel + " is not a path of a unit")
		case seen[f.Rel]:
			return bad("files: " + f.Rel + " is named twice")
		case f.Link == "" && (len(f.SHA256) != 64 || !domain.ValidSHA256(f.SHA256) || f.Size < 0):
			return bad("files: " + f.Rel + " needs its size and sha256")
		}
		seen[f.Rel] = true
		files = append(files, domain.TierFile{Rel: f.Rel, Size: f.Size, Link: f.Link})
	}
	// the unit is judged by its name, since the peer sends its files alone: a loose file of a
	// model folder with variants is a unit of its own, though the variants are not sent
	u, ok := domain.TierUnitNamed(files, req.Unit)
	if !ok || len(u.Files) != len(files) {
		return bad("unit: the files must be those of the one unit " + req.Unit)
	}
	dirs := map[string]bool{}
	for _, d := range unitDirs(u) {
		dirs[d] = true
	}
	for _, d := range req.NoCow {
		if !dirs[d] {
			return bad("nocow: " + d + " is not a directory of the unit")
		}
	}
	return u, nil
}

// TierIntake starts taking a unit of a peer's fast root into the cold root here. peer is the name
// of accept_into the caller was known as (by its address). A busy daemon refuses at once; any
// other answer is an intake the peer asks about until it has ended.
func (t *tierer) TierIntake(ctx context.Context, peer string, req domain.TierIntakeRequest) (*domain.TierIntake, error) {
	if !t.on() || t.plan.ColdPeer != nil {
		return nil, &domain.ValidationError{Problems: []string{"tiering: this machine takes no peer's retires (disk.tiering is off or its cold storage is on a peer)"}}
	}
	cfg, ok := t.acceptFrom(peer)
	if !ok {
		return nil, &domain.ValidationError{Problems: []string{"tiering: " + peer + " is not in disk.tiering.accept_into"}}
	}
	u, err := intakeUnit(req)
	if err != nil {
		return nil, err
	}
	now := t.now()
	in := domain.TierIntake{ID: newHoldID(), Peer: peer, Unit: u.Rel, State: domain.IntakeChecking, TotalBytes: u.Bytes, Since: now.UTC()}
	if !t.mu.TryLock() {
		in.State, in.Code, in.Detail = domain.IntakeRefused, domain.IntakeBusy, "this machine is moving models and takes one move at a time"
		return &in, nil
	}
	t.imu.Lock()
	life := t.life
	if life == nil {
		life = context.Background()
	}
	t.sweepIntakes(now)
	run := &intakeRun{in: in, polled: now}
	var ictx context.Context
	ictx, run.cancel = context.WithCancelCause(context.WithoutCancel(life))
	t.intakes[in.ID] = run
	t.iwg.Add(1)
	t.imu.Unlock()
	t.log.Info("a peer asked this machine to take a unit into cold storage", "unit", u.Rel, "peer", peer, "bytes", u.Bytes)
	go func() {
		defer t.iwg.Done()
		defer t.mu.Unlock()
		stopLife := context.AfterFunc(life, func() { run.cancel(errors.New("the daemon is stopping")) })
		defer stopLife()
		t.runIntake(ictx, run, cfg, u, req)
	}()
	return &in, nil
}

// runIntake takes the unit (mu held) and records how it ended.
func (t *tierer) runIntake(ctx context.Context, run *intakeRun, cfg domain.TierIntakeCfg, u domain.TierUnit, req domain.TierIntakeRequest) {
	began := t.now()
	watchDone := make(chan struct{})
	go func() { // a peer that stopped asking has gone: the copy is not wanted any more
		tick := time.NewTicker(t.beat)
		defer tick.Stop()
		for {
			select {
			case <-watchDone:
				return
			case <-ctx.Done():
				return
			case <-tick.C:
				t.imu.Lock()
				lapsed := t.now().Sub(run.polled) > t.holdTTL
				t.imu.Unlock()
				if lapsed {
					run.cancel(errIntakeNotPolled)
					return
				}
			}
		}
	}()
	code, why, already, copied := t.intake(ctx, run, cfg, u, req)
	close(watchDone)
	if cause := context.Cause(ctx); cause != nil && code != "" {
		code, why = domain.IntakeCancelled, errText(cause)
	}
	state := domain.IntakeDone
	switch code {
	case "":
	case domain.IntakeCancelled:
		state = domain.IntakeCancelled
	case domain.IntakeDiffers, domain.CodeDiskLow, domain.CodeDiskUnavailable, putManifest, CodeDiskUnreadable:
		state = domain.IntakeRefused
	default:
		state, code = domain.IntakeFailed, putFailed
	}
	t.imu.Lock()
	run.in.State, run.in.Already, run.in.Code, run.in.Detail = state, already, code, why
	if state == domain.IntakeDone {
		run.in.DoneBytes = run.in.TotalBytes
		run.in.CopiedBytes = &copied
	}
	run.ended = t.now()
	t.imu.Unlock()
	mv := domain.ModelMove{Unit: u.Rel, Direction: domain.MoveIntake, Peer: cfg.Peer, Bytes: u.Bytes, At: began.UTC(), Why: "a retire of " + cfg.Peer}
	if state == domain.IntakeDone {
		mv.Seconds = t.now().Sub(began).Seconds()
		mv.CopiedBytes = &copied
	} else {
		mv.Skipped = why
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	t.record(rctx, nil, mv)
}

// intake makes cold storage here hold the unit, copied from the peer's fast root by the entry's
// command and checked against the sums the peer sent.
func (t *tierer) intake(ctx context.Context, run *intakeRun, cfg domain.TierIntakeCfg, u domain.TierUnit, req domain.TierIntakeRequest) (code, why string, already bool, copiedBytes int64) {
	cold, ok := t.cold.(*coldSide)
	if !ok {
		return putFailed, "this machine has no cold root of its own", false, 0
	}
	if code, detail := cold.Ready(ctx); code != "" {
		return code, detail, false, 0
	}
	files, err := t.mover.Files(ctx, t.plan.Cold.Path)
	if err != nil {
		return CodeDiskUnreadable, "the models in cold storage could not be listed: " + errText(err), false, 0
	}
	have := filesByRel(files)
	sent := map[string]domain.TierSum{}
	for _, f := range req.Files {
		sent[f.Rel] = f
	}
	copied := false
	src := &peerSource{t: t, cfg: cfg.TierSourceCfg}
	progress := func(done int64) {
		t.imu.Lock()
		run.in.DoneBytes = done
		t.imu.Unlock()
	}
	ps := putSource{
		file: func(r string) domain.TierFile { return domain.TierFile{Rel: r, Size: sent[r].Size, Link: sent[r].Link} },
		sums: func(_ context.Context, rels []string) ([]domain.TierSum, string) {
			out := make([]domain.TierSum, 0, len(rels))
			for _, r := range rels {
				out = append(out, sent[r])
			}
			return out, ""
		},
		copy: func(ctx context.Context, rels []string, _ int64, progress func(int64)) ([]domain.TierSum, error) {
			copied = true
			t.imu.Lock()
			run.in.State = domain.IntakeCopying
			t.imu.Unlock()
			sub := u
			sub.Files, sub.Bytes = rels, 0
			for _, r := range rels {
				sub.Bytes += sent[r].Size
			}
			if _, err := src.Fetch(ctx, sub, rels, t.plan.Cold.Path, req.NoCow, false, progress); err != nil {
				// nothing of a copy that did not finish is kept, not even the directories made for it
				t.dropTmp(context.WithoutCancel(ctx), t.plan.Cold.Path, rels)
				return nil, err
			}
			t.imu.Lock()
			run.in.State = domain.IntakeChecking
			t.imu.Unlock()
			out := make([]domain.TierSum, 0, len(rels))
			for _, r := range rels {
				out = append(out, sent[r])
			}
			return out, nil
		},
		nocow: func(context.Context) []string { return req.NoCow },
	}
	code, why, copiedBytes = cold.putWith(ctx, u, ps, have, progress)
	return code, why, code == "" && !copied, copiedBytes
}

// TierIntakeStatus says how an intake of this peer stands; asking keeps it alive.
func (t *tierer) TierIntakeStatus(_ context.Context, peer, id string) (*domain.TierIntake, error) {
	t.imu.Lock()
	defer t.imu.Unlock()
	now := t.now()
	t.sweepIntakes(now)
	run, ok := t.intakes[id]
	if !ok || run.in.Peer != peer {
		return nil, domain.ErrNotFound
	}
	run.polled = now
	in := run.in
	return &in, nil
}

// TierIntakeCancel ends an intake of this peer; what was copied of it is removed.
func (t *tierer) TierIntakeCancel(_ context.Context, peer, id string) error {
	t.imu.Lock()
	run, ok := t.intakes[id]
	t.imu.Unlock()
	if !ok || run.in.Peer != peer {
		return domain.ErrNotFound
	}
	run.cancel(errIntakeCancelled)
	return nil
}

// sweepIntakes forgets the intakes that ended a while ago (imu held).
func (t *tierer) sweepIntakes(now time.Time) {
	for id, r := range t.intakes {
		if !r.ended.IsZero() && now.Sub(r.ended) > intakeKeep {
			delete(t.intakes, id)
		}
	}
}

// intakeList is the intakes this daemon knows, oldest first, for the disk status.
func (t *tierer) intakeList() []domain.TierIntake {
	t.imu.Lock()
	defer t.imu.Unlock()
	t.sweepIntakes(t.now())
	out := make([]domain.TierIntake, 0, len(t.intakes))
	for _, r := range t.intakes {
		out = append(out, r.in)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Since.Before(out[j].Since) })
	if len(out) == 0 {
		return nil
	}
	return out
}

// The Service's calls are the tierer's.
func (s *Service) TierIntake(ctx context.Context, peer string, req domain.TierIntakeRequest) (*domain.TierIntake, error) {
	return s.runner.tier.TierIntake(ctx, peer, req)
}
func (s *Service) TierIntakeStatus(ctx context.Context, peer, id string) (*domain.TierIntake, error) {
	return s.runner.tier.TierIntakeStatus(ctx, peer, id)
}
func (s *Service) TierIntakeCancel(ctx context.Context, peer, id string) error {
	return s.runner.tier.TierIntakeCancel(ctx, peer, id)
}
