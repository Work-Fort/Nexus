package service

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// A peer source: a model is staged from another machine's cold or fast root. The peer's daemon
// lists its units and manifests, holds a unit while it is copied and reads the sums when there is
// no manifest (it only reads); the copy itself is the configured command (an argv with no shell:
// rsync over a private link, say), run on this machine into a staging directory under the fast
// root. This machine does every write and every check: the files are renamed to their temporary
// names and go through place(), which checks them against the manifest's sums, or those the peer
// read, never against what the command says.

var (
	errHoldLost = errors.New("the peer's hold on the unit lapsed")
	errPeerLost = errors.New("the peer stopped answering")
	errStalled  = errors.New("the copy stalled: the staging directory stopped growing")
)

// stageDir is the hidden directory (never a unit) a copy command writes into.
const stageDir = ".nexus-stage"

// sources are the places a model may be staged from, in order: cold storage here, then the peers.
func (t *tierer) sources() []tierSource {
	out := []tierSource{t.cold}
	if c := t.plan.ColdPeer; c != nil {
		out[0] = &peerSource{t: t, cfg: *c} // a fresh listing for each stage
	}
	if t.peers != nil {
		for _, c := range t.plan.Sources {
			out = append(out, &peerSource{t: t, cfg: c})
		}
	}
	return out
}

func (t *tierer) sourceNames() []string {
	out := []string{}
	for _, c := range t.plan.Sources {
		out = append(out, c.Name())
	}
	return out
}

type peerSource struct {
	t       *tierer
	cfg     domain.TierSourceCfg
	listing *domain.TierListing
}

func (p *peerSource) Name() string { return p.cfg.Name() }

func (p *peerSource) Ready(ctx context.Context) (code, detail string) {
	if p.t.peers == nil {
		return domain.CodeDiskUnavailable, p.Name() + ": no line to the peer"
	}
	l, err := p.t.peers.TierUnits(ctx, p.cfg.Peer)
	if err != nil {
		return domain.CodeDiskUnavailable, "the peer cannot be asked: " + errText(err)
	}
	if _, ok := l.Roots[p.cfg.Root]; !ok {
		return domain.CodeDiskUnavailable, "the peer does not serve its " + p.cfg.Root + " root"
	}
	if _, down := l.Unavailable[p.cfg.Root]; down {
		what := "cold storage"
		if p.cfg.Root == "fast" {
			what = "fast disk"
		}
		return domain.CodeDiskUnavailable, p.cfg.Peer + "'s " + what + " is not mounted"
	}
	p.listing = &l
	return "", ""
}

func (p *peerSource) Units(ctx context.Context) ([]domain.TierUnit, error) {
	if p.listing == nil {
		if code, detail := p.Ready(ctx); code != "" {
			return nil, errors.New(detail)
		}
	}
	return p.listing.Units[p.cfg.Root], nil
}

func (p *peerSource) Manifest(ctx context.Context, model string) (*domain.ModelManifest, error) {
	data, ok, err := p.t.peers.TierManifest(ctx, p.cfg.Peer, p.cfg.Root, model)
	if err != nil || !ok {
		return nil, err
	}
	return domain.ParseManifest(data)
}

// Fetch holds the unit on the peer (renewing the hold while the command runs), prepares the
// staging directory here, runs the command with the unit's own timeout and a stall guard, and
// moves what it wrote to the temporary names. A lost hold, a stalled copy and a peer that stops
// answering end the command (its whole process group).
func (p *peerSource) Fetch(ctx context.Context, u domain.TierUnit, rels []string, dstRoot string, nocow []string, hash bool, progress func(int64)) ([]domain.TierSum, error) {
	t, cfg := p.t, p.cfg
	if p.listing == nil {
		if code, detail := p.Ready(ctx); code != "" {
			return nil, errors.New(detail)
		}
	}
	id := fmt.Sprintf("%x", t.now().UnixNano())
	stage := path.Join(stageDir, id)
	filesFrom := path.Join(dstRoot, stageDir, id+".files")
	defer func() { // whatever happened, nothing of the staging is left
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		_ = t.mover.Remove(c, dstRoot, stage)
		_ = t.mover.Remove(c, dstRoot, path.Join(stageDir, id+".files"))
	}()
	hold, err := t.peers.TierHold(ctx, cfg.Peer, cfg.Root, u.Rel)
	if err != nil {
		return nil, fmt.Errorf("the peer would not hold the unit: %w", err)
	}
	defer func() {
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		_ = t.peers.TierRelease(c, cfg.Peer, hold.ID)
	}()
	cctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	beatDone := make(chan struct{})
	go func() {
		tick := time.NewTicker(t.beat)
		defer tick.Stop()
		fails := 0
		for {
			select {
			case <-beatDone:
				return
			case <-cctx.Done():
				return
			case <-tick.C:
				switch err := t.peers.TierBeat(cctx, cfg.Peer, hold.ID); {
				case err == nil:
					fails = 0
				case errors.Is(err, domain.ErrNotFound):
					cancel(errHoldLost)
					return
				default:
					if fails++; fails >= 3 {
						cancel(errPeerLost)
						return
					}
				}
			}
		}
	}()
	defer close(beatDone)

	// the directories: the staging copies of the unit's, and the final ones that the temporary
	// names go in; the no-copy-on-write ones are marked (stage and final) before data is written
	var dirs, nc []string
	for _, d := range unitDirs(u) {
		dirs = append(dirs, path.Join(stage, d), d)
	}
	dirs = append(dirs, stage)
	for _, d := range nocow {
		nc = append(nc, path.Join(stage, d), d)
	}
	if _, err := t.mover.Copy(ctx, domain.CopyRequest{SrcRoot: dstRoot, DstRoot: dstRoot, Dirs: dirs, NoCow: nc}); err != nil {
		return nil, err
	}
	if err := t.mover.WriteFile(ctx, filesFrom, []byte(strings.Join(rels, "\n")+"\n")); err != nil {
		return nil, fmt.Errorf("the list of files could not be written: %w", err)
	}
	argv := cfg.ExpandCopy(map[string]string{
		"peer_host": cfg.Host, "src_root": p.listing.Roots[cfg.Root], "dst_root": path.Join(dstRoot, stage),
		"files_from": filesFrom, "unit": u.Rel,
	})
	measure := func(c context.Context) (int64, error) { return t.mover.DirBytes(c, path.Join(dstRoot, stage)) }
	stop := t.watchCopy(cctx, measure, u.Bytes, progress, &stallGuard{after: cfg.Stall()}, func() { cancel(errStalled) })
	runErr := t.mover.RunCommand(cctx, argv, cfg.Timeout())
	stop()
	if cause := context.Cause(cctx); cause != nil && ctx.Err() == nil {
		return nil, cause
	}
	if runErr != nil {
		return nil, fmt.Errorf("the copy command failed: %w", runErr)
	}
	for _, r := range rels {
		tmp := path.Join(dstRoot, r+domain.TierSuffixTmp)
		if err := t.mover.Rename(ctx, path.Join(dstRoot, stage, r), tmp); err != nil {
			return nil, fmt.Errorf("the copy command did not leave %s: %w", r, err)
		}
	}
	if !hash {
		return nil, nil
	}
	sums, err := t.peers.TierSums(ctx, cfg.Peer, cfg.Root, rels)
	if err != nil {
		return nil, fmt.Errorf("the peer could not read the files for their sums: %w", err)
	}
	if len(sums) != len(rels) {
		return nil, errors.New("the peer answered with the wrong number of sums")
	}
	return sums, nil
}
