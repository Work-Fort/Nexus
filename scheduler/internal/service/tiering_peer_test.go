package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// fakePeers is the destination's line to a peer: the calls go straight to the source's tierer,
// as the peer's daemon would answer them over HTTP.
type fakePeers struct {
	src  *tierer
	down bool
	// as is the name of accept_into the source knows this machine as; lost makes the source
	// forget every intake, mute makes its intake questions go unanswered
	as   string
	lost bool
	mute bool
	mu   sync.Mutex
	// calls counts what was asked
	calls map[string]int
}

func (p *fakePeers) note(what string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.calls == nil {
		p.calls = map[string]int{}
	}
	p.calls[what]++
	if p.down {
		return domain.ErrPeerUnreachable
	}
	return nil
}
func (p *fakePeers) count(what string) int { p.mu.Lock(); defer p.mu.Unlock(); return p.calls[what] }

func (p *fakePeers) TierUnits(ctx context.Context, _ string) (domain.TierListing, error) {
	if err := p.note("units"); err != nil {
		return domain.TierListing{}, err
	}
	l, err := p.src.TierListing(ctx)
	if err != nil {
		return domain.TierListing{}, err
	}
	return *l, nil
}
func (p *fakePeers) TierManifest(ctx context.Context, _, root, model string) ([]byte, bool, error) {
	if err := p.note("manifest"); err != nil {
		return nil, false, err
	}
	return p.src.TierManifest(ctx, root, model)
}
func (p *fakePeers) TierSums(ctx context.Context, _, root string, rels []string) ([]domain.TierSum, error) {
	if err := p.note("sums"); err != nil {
		return nil, err
	}
	return p.src.TierSums(ctx, root, rels)
}
func (p *fakePeers) TierHold(ctx context.Context, _, root, unit string) (domain.TierHold, error) {
	if err := p.note("hold"); err != nil {
		return domain.TierHold{}, err
	}
	h, err := p.src.TierHold(ctx, root, unit, "10.0.0.2")
	if err != nil {
		return domain.TierHold{}, err
	}
	return *h, nil
}
func (p *fakePeers) TierBeat(ctx context.Context, _, id string) error {
	if err := p.note("beat"); err != nil {
		return err
	}
	_, err := p.src.TierBeat(ctx, id)
	return err
}
func (p *fakePeers) TierIntake(ctx context.Context, _ string, req domain.TierIntakeRequest) (domain.TierIntake, error) {
	if err := p.note("intake"); err != nil {
		return domain.TierIntake{}, err
	}
	in, err := p.src.TierIntake(ctx, p.as, req)
	if problems, ok := IsValidation(err); ok { // as the API answers it
		return domain.TierIntake{}, &domain.PeerRefusal{Status: 422, Message: strings.Join(problems, "; ")}
	}
	if err != nil {
		return domain.TierIntake{}, err
	}
	return *in, nil
}
func (p *fakePeers) TierIntakeStatus(ctx context.Context, _, id string) (domain.TierIntake, error) {
	if err := p.note("intake status"); err != nil {
		return domain.TierIntake{}, err
	}
	p.mu.Lock()
	lost, mute := p.lost, p.mute
	p.mu.Unlock()
	if mute {
		return domain.TierIntake{}, domain.ErrPeerUnreachable
	}
	if lost {
		return domain.TierIntake{}, domain.ErrNotFound
	}
	in, err := p.src.TierIntakeStatus(ctx, p.as, id)
	if err != nil {
		return domain.TierIntake{}, err
	}
	return *in, nil
}
func (p *fakePeers) TierIntakeCancel(ctx context.Context, _, id string) error {
	if err := p.note("intake cancel"); err != nil {
		return err
	}
	return p.src.TierIntakeCancel(ctx, p.as, id)
}
func (p *fakePeers) TierRelease(ctx context.Context, _, id string) error {
	if err := p.note("release"); err != nil {
		return err
	}
	p.src.TierRelease(ctx, id)
	return nil
}

// peerPair is a source daemon (its cold root serves) and a destination that has it as a peer source.
type peerPair struct {
	src, dst *tierFix
	peers    *fakePeers
}

func newPeerPair(t *testing.T, root string) *peerPair {
	t.Helper()
	src := newTierFix(t, 100*domain.GiB)
	src.pol.Disk.Tiering.Serve = []string{"cold", "fast"}
	src.rebuild()
	dst := newTierFix(t, 100*domain.GiB)
	dst.pol.Disk.Tiering.Sources = []domain.TierSourceCfg{{Peer: "box2", Root: root, Host: "box2",
		Copy: []string{"fakecopy", "{files_from}", "{src_root}", "{dst_root}"}, TimeoutMin: 90, StallMin: 1}}
	dst.rebuild()
	fp := &fakePeers{src: src.tier}
	dst.tier.peers = fp
	dst.tier.beat = time.Millisecond
	dst.tier.poll = time.Millisecond
	return &peerPair{src: src, dst: dst, peers: fp}
}

// sumOf is the sha of a file on a fake machine.
func sumOf(t *testing.T, f *tierFix, root, rel string) string {
	t.Helper()
	s, err := f.fm.Sums(f.ctx, root, []string{rel})
	if err != nil {
		t.Fatal(err)
	}
	return s[0].SHA256
}

// A model that is only on a peer is copied by the configured command into a staging directory
// here, renamed to a temporary name, checked, and put in place; the peer held the unit and let it
// go, and nothing of the staging is left. Without a manifest the peer reads the sums.
func TestTierStageFromAPeer(t *testing.T) {
	t.Parallel()
	pp := newPeerPair(t, "cold")
	pp.src.put(pp.src.cold, "fam/q4/w.bin", 30)
	job := pp.dst.job(domain.JobPending, "fam/q4")
	job.Spec.Server.Flags["--model"] = domain.FlagEdit{Value: "fam/q4/w.bin"}
	if err := pp.dst.tier.stage(pp.dst.ctx, job); err != nil {
		t.Fatal(err)
	}
	if !pp.dst.exists(pp.dst.fast, "fam/q4/w.bin") || !pp.src.exists(pp.src.cold, "fam/q4/w.bin") {
		t.Fatal("the model is not on both machines")
	}
	if got := sumOf(t, pp.dst, pp.dst.fast, "fam/q4/w.bin"); got != sumOf(t, pp.src, pp.src.cold, "fam/q4/w.bin") {
		t.Error("the copy differs")
	}
	if len(job.Run.Moves) != 1 || job.Run.Moves[0].Direction != domain.MoveStage || !strings.Contains(job.Run.Moves[0].Why, "from peer box2 cold") {
		t.Errorf("moves: %+v", job.Run.Moves)
	}
	// the command, with its variables filled in, ran once with the unit's timeout
	var run string
	for _, l := range pp.dst.tierLines() {
		if strings.HasPrefix(l, "run ") {
			run = l
		}
	}
	if !strings.HasPrefix(run, "run 1h30m0s fakecopy ") || !strings.Contains(run, pp.src.cold) || !strings.Contains(run, filepath.Join(pp.dst.fast, ".nexus-stage")) {
		t.Errorf("command: %q", run)
	}
	if pp.peers.count("hold") != 1 || pp.peers.count("release") != 1 || len(pp.src.tier.heldList()) != 0 {
		t.Errorf("hold %d, release %d, held %v", pp.peers.count("hold"), pp.peers.count("release"), pp.src.tier.heldList())
	}
	if pp.peers.count("sums") != 1 { // no manifest: the peer read the sums
		t.Errorf("sums asked %d times", pp.peers.count("sums"))
	}
	if pp.dst.exists(pp.dst.fast, ".nexus-stage") || pp.dst.exists(pp.dst.fast, "fam/q4/w.bin"+domain.TierSuffixTmp) {
		t.Error("the staging or a temporary name was left")
	}
	// the peer is only read: nothing was written there
	if pp.src.logHas("copy") != 0 || pp.src.logHas("rename") != 0 || pp.src.logHas("remove") != 0 {
		t.Errorf("the peer's machine was written to: %v", pp.src.tierLines())
	}
}

// With a manifest on the peer whose sizes fit, its hashes are the check and the peer reads nothing.
func TestTierStageFromAPeerWithAManifest(t *testing.T) {
	t.Parallel()
	pp := newPeerPair(t, "cold")
	pp.src.put(pp.src.cold, "m/w.bin", 30)
	good := sumOf(t, pp.src, pp.src.cold, "m/w.bin")
	pp.src.writeManifest(pp.src.cold, "m", `{"files": {"w.bin": {"sha256": "`+good+`", "size": 30}}, "model": "m", "schema": 1}`)
	job := pp.dst.job(domain.JobPending, "m")
	if err := pp.dst.tier.stage(pp.dst.ctx, job); err != nil {
		t.Fatal(err)
	}
	if pp.peers.count("sums") != 0 || pp.src.logHas("sums") != 1 { // the one is this test's own look
		t.Errorf("sums asked %d, source log %v", pp.peers.count("sums"), pp.src.tierLines())
	}
	// a manifest that is wrong fails the stage-in, whatever the command did
	if err := os.RemoveAll(filepath.Join(pp.dst.fast, "m")); err != nil {
		t.Fatal(err)
	}
	pp.src.writeManifest(pp.src.cold, "m", `{"files": {"w.bin": {"sha256": "`+strings.Repeat("0", 64)+`", "size": 30}}, "model": "m", "schema": 1}`)
	err := pp.dst.tier.stage(pp.dst.ctx, pp.dst.job(domain.JobPending, "m"))
	var tf *tierFailure
	if !asTierFailure(err, &tf) || tf.code != domain.CodeTierFailed || !strings.Contains(tf.detail, "does not match") || pp.dst.exists(pp.dst.fast, "m") {
		t.Errorf("wrong manifest: %v", err)
	}
	// a command that damages the copy is caught by the peer's sums too
	pp.src.writeManifest(pp.src.cold, "m", `{"files": {}, "model": "m", "schema": 1}`)
	pp.dst.flag("corrupt.run")
	err = pp.dst.tier.stage(pp.dst.ctx, pp.dst.job(domain.JobPending, "m"))
	if !asTierFailure(err, &tf) || !strings.Contains(tf.detail, "does not match") || pp.dst.exists(pp.dst.fast, "m") {
		t.Errorf("corrupt command: %v", err)
	}
}

// This machine's cold storage is asked first; the peer is not touched when it has the unit. When
// the local copy fails its check, the peer's is tried.
func TestTierPeerIsTheNextSource(t *testing.T) {
	t.Parallel()
	pp := newPeerPair(t, "cold")
	pp.src.put(pp.src.cold, "m/w.bin", 30)
	pp.dst.put(pp.dst.cold, "m/w.bin", 30)
	if err := pp.dst.tier.stage(pp.dst.ctx, pp.dst.job(domain.JobPending, "m")); err != nil {
		t.Fatal(err)
	}
	if pp.peers.count("hold") != 0 || pp.dst.logHas("run") != 0 {
		t.Errorf("the peer was used: %v", pp.dst.tierLines())
	}
	// the local copy is damaged on its way: the peer's takes over
	if err := os.RemoveAll(filepath.Join(pp.dst.fast, "m")); err != nil {
		t.Fatal(err)
	}
	pp.dst.flag("corrupt.copy")
	job := pp.dst.job(domain.JobPending, "m")
	if err := pp.dst.tier.stage(pp.dst.ctx, job); err != nil {
		t.Fatal(err)
	}
	if len(job.Run.Moves) != 1 || !strings.Contains(job.Run.Moves[0].Why, "from peer box2 cold") || !pp.dst.exists(pp.dst.fast, "m/w.bin") {
		t.Errorf("moves: %+v", job.Run.Moves)
	}
}

// A peer that does not answer: when nothing else has the model the job fails disk_unavailable
// with the peer named, never model_missing; a model that is nowhere is still model_missing.
func TestTierPeerDown(t *testing.T) {
	t.Parallel()
	pp := newPeerPair(t, "cold")
	pp.src.put(pp.src.cold, "m/w.bin", 30)
	pp.peers.down = true
	err := pp.dst.tier.stage(pp.dst.ctx, pp.dst.job(domain.JobPending, "m"))
	var tf *tierFailure
	if !asTierFailure(err, &tf) || tf.code != domain.CodeDiskUnavailable || !strings.Contains(tf.detail, "peer box2 cold") || !strings.Contains(tf.detail, "m/w.bin") {
		t.Errorf("peer down: %v", err)
	}
	// the peer is up and has not got it, cold storage here is up: missing
	pp.peers.down = false
	err = pp.dst.tier.stage(pp.dst.ctx, pp.dst.job(domain.JobPending, "ghost"))
	if !asTierFailure(err, &tf) || tf.code != domain.CodeModelMissing {
		t.Errorf("missing: %v", err)
	}
	// a peer that answers the listing but whose command fails fails the stage with tier_failed
	pp.dst.flag("fail.run")
	err = pp.dst.tier.stage(pp.dst.ctx, pp.dst.job(domain.JobPending, "m"))
	if !asTierFailure(err, &tf) || tf.code != domain.CodeTierFailed || !strings.Contains(tf.detail, "the copy command failed") || pp.dst.exists(pp.dst.fast, ".nexus-stage") {
		t.Errorf("command fails: %v", err)
	}
	if len(pp.src.tier.heldList()) != 0 {
		t.Error("the hold was kept after a failure")
	}
}

// waitFor polls a condition a few milliseconds apart; the machines here are in memory.
func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 2000; i++ {
		if ok() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// A hold that lapses on the peer (its heartbeat is answered not found) ends the copy command and
// fails the stage; the staging is removed.
func TestTierPeerHoldLostEndsTheCopy(t *testing.T) {
	t.Parallel()
	pp := newPeerPair(t, "cold")
	pp.src.put(pp.src.cold, "m/w.bin", 30)
	pp.dst.flag("hold.run") // the command runs until it is killed
	errc := make(chan error, 1)
	go func() { errc <- pp.dst.tier.stage(pp.dst.ctx, pp.dst.job(domain.JobPending, "m")) }()
	waitFor(t, "the hold", func() bool { return len(pp.src.tier.heldList()) == 1 })
	pp.src.tier.TierRelease(pp.src.ctx, pp.src.tier.heldList()[0].ID) // as if it had lapsed
	err := <-errc
	var tf *tierFailure
	if !asTierFailure(err, &tf) || tf.code != domain.CodeTierFailed || !strings.Contains(tf.detail, errHoldLost.Error()) {
		t.Errorf("stage: %v", err)
	}
	if pp.dst.exists(pp.dst.fast, ".nexus-stage") || pp.dst.exists(pp.dst.fast, "m") {
		t.Error("something was left")
	}
}

// A copy whose staging directory stops growing for the stall time is ended. The clock is a fake
// that moves a minute at every look, so no time passes.
func TestTierPeerStalledCopyIsKilled(t *testing.T) {
	t.Parallel()
	pp := newPeerPair(t, "cold")
	pp.src.put(pp.src.cold, "m/w.bin", 30)
	var mu sync.Mutex
	at := time.Now()
	pp.dst.tier.clock = func() time.Time { mu.Lock(); defer mu.Unlock(); at = at.Add(time.Minute); return at }
	pp.dst.flag("hold.run")
	err := pp.dst.tier.stage(pp.dst.ctx, pp.dst.job(domain.JobPending, "m"))
	var tf *tierFailure
	if !asTierFailure(err, &tf) || !strings.Contains(tf.detail, errStalled.Error()) {
		t.Errorf("stage: %v", err)
	}
	if pp.dst.exists(pp.dst.fast, ".nexus-stage") || len(pp.src.tier.heldList()) != 0 {
		t.Error("something was left")
	}
}

func TestStallGuard(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	g := &stallGuard{after: 10 * time.Minute}
	steps := []struct {
		after time.Duration
		bytes int64
		stall bool
	}{{0, 0, false}, {5 * time.Minute, 0, false}, {9 * time.Minute, 100, false}, {18 * time.Minute, 100, false}, {19 * time.Minute, 100, true}, {20 * time.Minute, 200, false}}
	for i, s := range steps {
		if got := g.observe(at.Add(s.after), s.bytes); got != s.stall {
			t.Errorf("step %d: %v, want %v", i, got, s.stall)
		}
	}
}

// The source side: a held unit of the fast root is not retired; the hold lapses with its
// heartbeats (a fake clock) and shows in the status; only listed files are read; a root that is
// not served is refused.
func TestTierServeHoldsAndReads(t *testing.T) {
	t.Parallel()
	f := threeModels(t)
	f.pol.Disk.Tiering.Serve = []string{"fast"}
	f.rebuild()
	f.setAge(f.fast, "a", 9*time.Hour) // the oldest
	f.setAge(f.fast, "b", 4*time.Hour)
	h, err := f.tier.TierHold(f.ctx, "fast", "a", "10.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	if st := f.tier.status(f.ctx); len(st.Holds) != 1 || st.Holds[0].Unit != "a" || st.Holds[0].Peer != "10.0.0.2" || len(st.Serves) != 1 {
		t.Errorf("status: %+v", st)
	}
	if code, detail := f.tier.guard(f.ctx, f.job(domain.JobRunning, "z"), stepDisk); code != "" {
		t.Fatalf("guard: %s %s", code, detail)
	}
	if !f.exists(f.fast, "a/w.bin") || f.exists(f.fast, "b") {
		t.Errorf("a (held) must stay, b go: a:%v b:%v", f.exists(f.fast, "a/w.bin"), f.exists(f.fast, "b"))
	}
	// the heartbeats stop: the hold lapses and the unit may go
	f.now = f.now.Add(f.tier.holdTTL + time.Second)
	if _, err := f.tier.TierBeat(f.ctx, h.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("beat of a lapsed hold: %v", err)
	}
	if len(f.tier.status(f.ctx).Holds) != 0 {
		t.Error("the lapsed hold is listed")
	}
	// reads: a listed file, an unlisted one, an unserved root, an unknown unit
	if s, err := f.tier.TierSums(f.ctx, "fast", []string{"c/w.bin"}); err != nil || len(s) != 1 || s[0].Size != 40 {
		t.Errorf("sums: %v %v", s, err)
	}
	if _, err := f.tier.TierSums(f.ctx, "fast", []string{"../../etc/passwd"}); err == nil {
		t.Error("an unlisted path was read")
	}
	if _, err := f.tier.TierSums(f.ctx, "cold", []string{"x"}); err == nil {
		t.Error("an unserved root was read")
	}
	if _, err := f.tier.TierHold(f.ctx, "fast", "nope", "p"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("hold of an unknown unit: %v", err)
	}
	if l, err := f.tier.TierListing(f.ctx); err != nil || len(l.Units["fast"]) == 0 || l.Roots["fast"] != f.fast || l.Roots["cold"] != "" {
		t.Errorf("listing: %+v %v", l, err)
	}
	// a machine that serves nothing refuses
	g := threeModels(t)
	if _, err := g.tier.TierListing(g.ctx); err == nil {
		t.Error("a machine with no serve lists its models")
	}
}

// A peer whose served root's volume is not mounted says so in its listing, rather than listing it
// empty: a model only there fails with disk_unavailable naming the peer, never model_missing. No
// mount command runs on the peer for a listing.
func TestTierPeerRootNotMounted(t *testing.T) {
	t.Parallel()
	pp := newPeerPair(t, "cold")
	pp.src.pol.Disk.Tiering.MountCommand = []string{"mount", "/x"}
	pp.src.rebuild()
	pp.peers.src = pp.src.tier
	pp.src.put(pp.src.cold, "m/w.bin", 30)
	pp.src.mach.unmounted[volCold] = true
	l, err := pp.src.tier.TierListing(pp.src.ctx)
	if err != nil || l.Unavailable["cold"] == "" || len(l.Units["cold"]) != 0 || l.Unavailable["fast"] != "" || pp.src.logHas("mount") != 0 {
		t.Fatalf("listing: %+v %v", l, err)
	}
	err = pp.dst.tier.stage(pp.dst.ctx, pp.dst.job(domain.JobPending, "m"))
	var tf *tierFailure
	if !asTierFailure(err, &tf) || tf.code != domain.CodeDiskUnavailable || !strings.Contains(tf.detail, "box2's cold storage is not mounted") {
		t.Errorf("stage: %v", err)
	}
}
