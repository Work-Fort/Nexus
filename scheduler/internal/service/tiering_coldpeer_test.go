package service

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

var fakeCopy = []string{"fakecopy", "{files_from}", "{src_root}", "{dst_root}"}

// coldPair is a machine whose cold storage is on a peer (a, known to b as laptop) and the peer
// that holds the cold disk (b, known to a as store). Each calls the other's tierer directly, as
// its daemon would answer over HTTP. Files are a few bytes; waits are a millisecond.
type coldPair struct {
	a, b     *tierFix
	toB, toA *fakePeers
}

func newColdPair(t *testing.T) *coldPair {
	t.Helper()
	b := newTierFix(t, 100*domain.GiB)
	b.pol.Disk.Tiering.Serve = []string{"cold"}
	b.pol.Disk.Tiering.AcceptInto = []domain.TierIntakeCfg{{
		TierSourceCfg: domain.TierSourceCfg{Peer: "laptop", Root: "fast", Host: "laptop", Copy: fakeCopy, TimeoutMin: 90, StallMin: 1},
		From:          []string{"127.0.0.3"}}}
	b.rebuild()
	a := newTierFix(t, stepWant+10) // a unit of 30 bytes is 20 too many for a step
	a.pol.Disk.Tiering.ColdRoot = ""
	a.pol.Disk.Tiering.Serve = []string{"fast"}
	a.pol.Disk.Tiering.ColdPeer = domain.TierSourceCfg{Peer: "store", Copy: fakeCopy, TimeoutMin: 90, StallMin: 1}
	a.rebuild()
	cp := &coldPair{a: a, b: b, toB: &fakePeers{src: b.tier, as: "laptop"}, toA: &fakePeers{src: a.tier}}
	a.tier.peers, b.tier.peers = cp.toB, cp.toA
	for _, f := range []*tierFix{a, b} {
		f.tier.beat, f.tier.poll = time.Millisecond, time.Millisecond
	}
	t.Cleanup(b.tier.waitIntakes)
	return cp
}

// model puts an old unit m/w.bin of 30 bytes on a's fast disk.
func (cp *coldPair) model() {
	cp.a.put(cp.a.fast, "m/w.bin", 30)
	cp.a.setAge(cp.a.fast, "m", 5*time.Hour)
}

func (cp *coldPair) guard() (code, detail string) {
	return cp.a.tier.guard(cp.a.ctx, cp.a.job(domain.JobRunning, "other"), stepDisk)
}

func lastMove(t *testing.T, f *tierFix) domain.ModelMove {
	t.Helper()
	st := f.tier.status(f.ctx)
	if st == nil || len(st.Recent) == 0 {
		t.Fatal("no move recorded")
	}
	return st.Recent[len(st.Recent)-1]
}

// A step's disk guard retires to the peer: the peer copies the unit from this machine's fast root
// with its own command, checks it against the sums this machine sent and keeps it in its manifest;
// only then does the fast copy go. Both sides record the move and name the other.
func TestTierRetireToAPeer(t *testing.T) {
	t.Parallel()
	cp := newColdPair(t)
	cp.model()
	want := sumOf(t, cp.a, cp.a.fast, "m/w.bin")
	if code, detail := cp.guard(); code != "" {
		t.Fatalf("guard: %s %s", code, detail)
	}
	if cp.a.exists(cp.a.fast, "m") || !cp.b.exists(cp.b.cold, "m/w.bin") || sumOf(t, cp.b, cp.b.cold, "m/w.bin") != want {
		t.Fatal("the unit is not in the peer's cold storage alone")
	}
	if e, ok := cp.b.readManifest(cp.b.cold, "m").File("w.bin"); !ok || e.SHA256 != want {
		t.Errorf("the peer's manifest: %+v", e)
	}
	if mv := lastMove(t, cp.a); mv.Direction != domain.MoveRetire || mv.Peer != "store" || mv.Skipped != "" || mv.CopiedBytes == nil || *mv.CopiedBytes != 30 {
		t.Errorf("this machine's move: %+v", mv)
	}
	cp.b.tier.waitIntakes()
	if mv := lastMove(t, cp.b); mv.Direction != domain.MoveIntake || mv.Peer != "laptop" || mv.Skipped != "" {
		t.Errorf("the peer's move: %+v", mv)
	}
	// the peer ran its command against this machine's fast root; this machine copied nothing
	var run string
	for _, l := range cp.b.tierLines() {
		if strings.HasPrefix(l, "run ") {
			run = l
		}
	}
	if !strings.HasPrefix(run, "run 1h30m0s fakecopy ") || !strings.Contains(run, cp.a.fast) {
		t.Errorf("the peer's command: %q", run)
	}
	if cp.a.logHas("copy") != 0 || cp.toA.count("hold") != 1 || cp.toA.count("release") != 1 || len(cp.a.tier.heldList()) != 0 {
		t.Errorf("copy %d, hold %d, release %d", cp.a.logHas("copy"), cp.toA.count("hold"), cp.toA.count("release"))
	}
	if cp.b.exists(cp.b.cold, ".nexus-stage") || cp.b.exists(cp.b.cold, "m/w.bin"+domain.TierSuffixTmp) {
		t.Error("the peer left its staging")
	}
	notes := strings.Join(cp.a.note.got(), "\n")
	if !strings.Contains(notes, "retired to store's cold storage: m") {
		t.Errorf("notices: %s", notes)
	}
	st := cp.a.tier.status(cp.a.ctx)
	if st.ColdPeer != "store" || st.ColdRoot != "" {
		t.Errorf("status: cold %q, peer %q", st.ColdRoot, st.ColdPeer)
	}
	if in := cp.b.tier.status(cp.b.ctx).Intakes; len(in) != 1 || in[0].State != domain.IntakeDone || in[0].Peer != "laptop" {
		t.Errorf("the peer's intakes: %+v", in)
	}
	// and the unit comes back from the peer's cold storage, the first source
	job := cp.a.job(domain.JobPending, "m")
	if err := cp.a.tier.stage(cp.a.ctx, job); err != nil || !cp.a.exists(cp.a.fast, "m/w.bin") {
		t.Fatalf("stage back: %v", err)
	}
	if len(job.Run.Moves) != 1 || !strings.Contains(job.Run.Moves[0].Why, "peer store cold") {
		t.Errorf("stage moves: %+v", job.Run.Moves)
	}
}

// What the peer's cold storage has of the unit already is compared and never copied again;
// a different copy is never replaced, and the unit stays.
func TestTierRetireToAPeerComparesWhatItHas(t *testing.T) {
	t.Parallel()
	cp := newColdPair(t)
	cp.model()
	cp.b.put(cp.b.cold, "m/w.bin", 30) // the same bytes, no manifest: the peer reads its copy
	if code, detail := cp.guard(); code != "" {
		t.Fatalf("guard: %s %s", code, detail)
	}
	cp.b.tier.waitIntakes()
	if cp.a.exists(cp.a.fast, "m") || cp.b.logHas("run ") != 0 {
		t.Errorf("already there: fast %v, peer ran %d", cp.a.exists(cp.a.fast, "m"), cp.b.logHas("run "))
	}
	// no byte crossed, and both moves say so
	if mv := lastMove(t, cp.a); mv.CopiedBytes == nil || *mv.CopiedBytes != 0 || mv.Bytes != 30 {
		t.Errorf("this machine's move: %+v", mv)
	}
	if mv := lastMove(t, cp.b); mv.CopiedBytes == nil || *mv.CopiedBytes != 0 {
		t.Errorf("the peer's move: %+v", mv)
	}

	cp = newColdPair(t)
	cp.model()
	cp.b.put(cp.b.cold, "m/w.bin", 30)
	if err := writeBytes(cp.b.cold, "m/w.bin", strings.Repeat("y", 30)); err != nil {
		t.Fatal(err)
	}
	code, detail := cp.guard()
	if code != domain.CodeDiskLow || !strings.Contains(detail, "store: cold storage has a different copy") || !cp.a.exists(cp.a.fast, "m/w.bin") {
		t.Errorf("differs: %s %s", code, detail)
	}
}

// When the peer cannot be asked, or its cold storage is not mounted, the retire ends with
// disk_unavailable and nothing leaves the fast disk.
func TestTierRetireToAPeerThatIsAway(t *testing.T) {
	t.Parallel()
	cp := newColdPair(t)
	cp.model()
	cp.toB.down = true
	if code, _ := cp.guard(); code != domain.CodeDiskUnavailable || !cp.a.exists(cp.a.fast, "m/w.bin") {
		t.Errorf("peer down: %s", code)
	}
	cp.toB.down = false
	cp.b.mach.unmounted[volCold] = true
	code, detail := cp.guard()
	if code != domain.CodeDiskUnavailable || !strings.Contains(detail, "store's cold storage is not mounted") || !cp.a.exists(cp.a.fast, "m/w.bin") || cp.toB.count("intake") != 0 {
		t.Errorf("peer's cold storage away: %s %s", code, detail)
	}
	// the peer checks its own cold storage when it is asked all the same
	sums, _ := cp.a.fm.Sums(cp.a.ctx, cp.a.fast, []string{"m/w.bin"})
	in, err := cp.b.tier.TierIntake(cp.b.ctx, "laptop", domain.TierIntakeRequest{Root: "cold", Unit: "m", Files: sums})
	if err != nil {
		t.Fatal(err)
	}
	cp.b.tier.waitIntakes()
	if got, _ := cp.b.tier.TierIntakeStatus(cp.b.ctx, "laptop", in.ID); got.State != domain.IntakeRefused || got.Code != domain.CodeDiskUnavailable {
		t.Errorf("intake with cold storage away: %+v", got)
	}
}

// A peer that is moving models refuses at once (one move at a time); one that does not know
// this machine refuses; the unit stays and the step fails with disk_low naming why.
func TestTierRetireToAPeerRefusals(t *testing.T) {
	t.Parallel()
	cp := newColdPair(t)
	cp.model()
	cp.b.tier.mu.Lock()
	code, detail := cp.guard()
	cp.b.tier.mu.Unlock()
	if code != domain.CodeDiskLow || !strings.Contains(detail, "takes one move at a time") || !cp.a.exists(cp.a.fast, "m/w.bin") {
		t.Errorf("busy: %s %s", code, detail)
	}
	cp.toB.as = "stranger"
	code, detail = cp.guard()
	if code != domain.CodeDiskLow || !strings.Contains(detail, "not in disk.tiering.accept_into") || !cp.a.exists(cp.a.fast, "m/w.bin") {
		t.Errorf("unknown peer: %s %s", code, detail)
	}
}

// A copy that the peer's check rejects leaves nothing on the peer and the unit here.
func TestTierRetireToAPeerCheckFails(t *testing.T) {
	t.Parallel()
	cp := newColdPair(t)
	cp.model()
	cp.b.flag("corrupt.run")
	code, detail := cp.guard()
	if code != domain.CodeDiskLow || !strings.Contains(detail, "does not match") || !cp.a.exists(cp.a.fast, "m/w.bin") {
		t.Errorf("corrupt: %s %s", code, detail)
	}
	cp.b.tier.waitIntakes()
	if cp.b.exists(cp.b.cold, "m") || cp.b.exists(cp.b.cold, ".nexus-stage") {
		t.Error("the peer kept something of a copy that failed its check")
	}
	if in := cp.b.tier.intakeList(); len(in) != 1 || in[0].State != domain.IntakeFailed {
		t.Errorf("intakes: %+v", in)
	}
}

// A peer that forgot the move (it restarted) leaves the unit here; a later retire finds the unit
// in its cold storage and only removes the fast copy.
func TestTierRetireToAPeerThatRestarted(t *testing.T) {
	t.Parallel()
	cp := newColdPair(t)
	cp.model()
	cp.toB.lost = true
	code, detail := cp.guard()
	if code != domain.CodeDiskLow || !strings.Contains(detail, "no longer knows the move") || !cp.a.exists(cp.a.fast, "m/w.bin") {
		t.Errorf("lost: %s %s", code, detail)
	}
	cp.b.tier.waitIntakes() // the peer finished it all the same
	cp.toB.lost = false
	runs := cp.b.logHas("run ")
	if code, detail := cp.guard(); code != "" || cp.a.exists(cp.a.fast, "m") || cp.b.logHas("run ") != runs {
		t.Errorf("again: %s %s, runs %d -> %d", code, detail, runs, cp.b.logHas("run "))
	}
}

// Three questions in a row without an answer end the wait: the move is cancelled on the peer
// (its command killed, nothing kept) and the unit stays.
func TestTierRetireToAPeerThatStopsAnswering(t *testing.T) {
	t.Parallel()
	cp := newColdPair(t)
	cp.model()
	cp.b.flag("hold.run") // the peer's command waits until it is killed
	cp.toB.mute = true
	code, detail := cp.guard()
	if code != domain.CodeDiskLow || !strings.Contains(detail, "stopped answering") || !cp.a.exists(cp.a.fast, "m/w.bin") {
		t.Errorf("mute: %s %s", code, detail)
	}
	cp.b.tier.waitIntakes()
	if in := cp.b.tier.intakeList(); len(in) != 1 || in[0].State != domain.IntakeCancelled || cp.toB.count("intake cancel") != 1 {
		t.Errorf("intakes: %+v", in)
	}
	if cp.b.exists(cp.b.cold, "m") || cp.b.exists(cp.b.cold, ".nexus-stage") || len(cp.a.tier.heldList()) != 0 {
		t.Error("something was left")
	}
}

// An intake that its peer stopped asking about is cancelled on the peer's side as well.
func TestTierIntakeLapsesWithoutQuestions(t *testing.T) {
	t.Parallel()
	cp := newColdPair(t)
	cp.model()
	cp.b.flag("hold.run")
	cp.b.tier.holdTTL = -time.Second // lapsed at the first look
	u := domain.TierUnits([]domain.TierFile{{Rel: "m/w.bin", Size: 30}})[0]
	sums, _ := cp.a.fm.Sums(cp.a.ctx, cp.a.fast, u.Files)
	in, err := cp.b.tier.TierIntake(cp.b.ctx, "laptop", domain.TierIntakeRequest{Root: "cold", Unit: "m", Files: sums})
	if err != nil || in.State != domain.IntakeChecking {
		t.Fatalf("intake: %+v %v", in, err)
	}
	cp.b.tier.waitIntakes()
	got := cp.b.tier.intakeList()
	if len(got) != 1 || got[0].State != domain.IntakeCancelled || !strings.Contains(got[0].Detail, errIntakeNotPolled.Error()) {
		t.Errorf("intakes: %+v", got)
	}
	if _, err := cp.b.tier.TierIntakeStatus(cp.b.ctx, "other", in.ID); err != domain.ErrNotFound {
		t.Errorf("another peer's question: %v", err)
	}
}

// A copy on the peer whose staging directory stops growing is killed by the peer's stall guard
// (a clock that moves a minute at every look, so no time passes).
func TestTierIntakeStallIsKilled(t *testing.T) {
	t.Parallel()
	cp := newColdPair(t)
	cp.model()
	cp.b.flag("hold.run")
	cp.b.tier.holdTTL = 1000 * time.Hour
	var mu sync.Mutex
	at := time.Now()
	cp.b.tier.clock = func() time.Time { mu.Lock(); defer mu.Unlock(); at = at.Add(time.Minute); return at }
	code, detail := cp.guard()
	if code != domain.CodeDiskLow || !strings.Contains(detail, errStalled.Error()) || !cp.a.exists(cp.a.fast, "m/w.bin") {
		t.Errorf("stall: %s %s", code, detail)
	}
	cp.b.tier.waitIntakes()
	if cp.b.exists(cp.b.cold, ".nexus-stage") || cp.b.exists(cp.b.cold, "m") {
		t.Error("the stalled copy left something")
	}
}

// A file that changed while the peer copied the unit keeps the unit on the fast disk.
func TestTierRetireToAPeerKeepsAChangedFile(t *testing.T) {
	t.Parallel()
	cp := newColdPair(t)
	cp.model()
	files, _ := cp.a.fm.Files(cp.a.ctx, cp.a.fast)
	fast := filesByRel(files)
	f := fast["m/w.bin"]
	f.Mtime = f.Mtime.Add(-time.Minute) // as it was listed before it changed
	fast["m/w.bin"] = f
	u := domain.TierUnits(files)[0]
	put, _ := cp.a.tier.cold.forRetire(cp.a.ctx)
	if _, why, abort := put(cp.a.ctx, u, fast, nil); !strings.Contains(why, "changed while store copied it") || abort != "" {
		t.Errorf("put: %q %q", why, abort)
	}
	if !cp.a.exists(cp.a.fast, "m/w.bin") {
		t.Error("the fast copy went")
	}
}

// What a peer sends is checked: the files of one unit, plain paths, with sums, and no-copy-on-write
// directories of its own.
func TestTierIntakeRequestIsChecked(t *testing.T) {
	t.Parallel()
	sum := strings.Repeat("ab", 32)
	ok := domain.TierIntakeRequest{Root: "cold", Unit: "m", Files: []domain.TierSum{{Rel: "m/a.bin", Size: 3, SHA256: sum}, {Rel: "m/b.bin", Size: 3, SHA256: sum}}, NoCow: []string{"m"}}
	if _, err := intakeUnit(ok); err != nil {
		t.Fatalf("a good request: %v", err)
	}
	for name, mut := range map[string]func(*domain.TierIntakeRequest){
		"fast root":     func(r *domain.TierIntakeRequest) { r.Root = "fast" },
		"no files":      func(r *domain.TierIntakeRequest) { r.Files = nil },
		"leaves":        func(r *domain.TierIntakeRequest) { r.Files[0].Rel = "../etc/passwd" },
		"hidden":        func(r *domain.TierIntakeRequest) { r.Files[0].Rel = "m/.cache/x" },
		"twice":         func(r *domain.TierIntakeRequest) { r.Files[1].Rel = "m/a.bin" },
		"no sum":        func(r *domain.TierIntakeRequest) { r.Files[0].SHA256 = "" },
		"two units":     func(r *domain.TierIntakeRequest) { r.Files[1].Rel = "n/b.bin" },
		"another unit":  func(r *domain.TierIntakeRequest) { r.Unit = "n" },
		"foreign nocow": func(r *domain.TierIntakeRequest) { r.NoCow = []string{"etc"} },
	} {
		r := ok
		r.Files = append([]domain.TierSum{}, ok.Files...)
		mut(&r)
		if _, err := intakeUnit(r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a loose file of a model folder with variants is a unit of its own, though the peer sends
	// it alone (unit refused for a while: seen alone the folder held only files); a folder of
	// files and a split set beside variants are units as before
	for unit, rels := range map[string][]string{
		"fam/draft.gguf":            {"fam/draft.gguf"},
		"fam/m-00001-of-00002.gguf": {"fam/m-00001-of-00002.gguf", "fam/m-00002-of-00002.gguf"},
		"fam/q4":                    {"fam/q4/a.gguf", "fam/q4/sub/b.gguf"},
		"flat":                      {"flat/a.gguf", "flat/b.json"},
		"solo.gguf":                 {"solo.gguf"},
		"s-00001-of-00002.gguf":     {"s-00001-of-00002.gguf", "s-00002-of-00002.gguf"},
	} {
		r := domain.TierIntakeRequest{Root: "cold", Unit: unit}
		for _, rel := range rels {
			r.Files = append(r.Files, domain.TierSum{Rel: rel, Size: 3, SHA256: sum})
		}
		if u, err := intakeUnit(r); err != nil || u.Rel != unit || len(u.Files) != len(rels) {
			t.Errorf("%s: %v %+v", unit, err, u)
		}
	}
	// and files that are not one unit are still refused
	for name, r := range map[string]struct {
		unit string
		rels []string
	}{
		"two loose files":         {"fam/draft.gguf", []string{"fam/draft.gguf", "fam/mmproj.gguf"}},
		"a file of a variant":     {"fam/draft.gguf", []string{"fam/draft.gguf", "fam/q4/a.gguf"}},
		"another model":           {"fam/draft.gguf", []string{"fam/draft.gguf", "other/x.gguf"}},
		"the folder by its name":  {"fam", []string{"fam/draft.gguf", "fam/q4/a.gguf"}},
		"a name it is not":        {"fam/mmproj.gguf", []string{"fam/draft.gguf"}},
		"a variant's file alone":  {"fam/q4/a.gguf", []string{"fam/q4/a.gguf"}},
		"half a split set":        {"fam/m-00001-of-00002.gguf", []string{"fam/m-00001-of-00002.gguf", "fam/x.gguf"}},
		"two top-level files":     {"a.gguf", []string{"a.gguf", "b.gguf"}},
		"outside the unit's tree": {"fam/q4", []string{"fam/q4/a.gguf", "fam/q8/a.gguf"}},
	} {
		req := domain.TierIntakeRequest{Root: "cold", Unit: r.unit}
		for _, rel := range r.rels {
			req.Files = append(req.Files, domain.TierSum{Rel: rel, Size: 3, SHA256: sum})
		}
		if u, err := intakeUnit(req); err == nil {
			t.Errorf("%s: accepted as %+v", name, u)
		}
	}
	// a machine whose own cold storage is on a peer takes nobody's units, nor does a peer not listed
	cp := newColdPair(t)
	if _, err := cp.a.tier.TierIntake(context.Background(), "laptop", ok); err == nil {
		t.Error("a machine with cold storage on a peer took a unit")
	}
	if _, err := cp.b.tier.TierIntake(context.Background(), "stranger", ok); err == nil {
		t.Error("a peer not in accept_into was taken from")
	}
}

// Recovery with cold storage on a peer: a removal begun is finished when the peer has the file
// and undone when it has not; when the peer does not answer it is left, and resolved before the
// next move once the peer answers.
func TestTierRecoverWithColdOnAPeer(t *testing.T) {
	t.Parallel()
	cp := newColdPair(t)
	del := domain.TierSuffixDel
	cp.a.put(cp.a.fast, "done/w.bin"+del, 5)
	cp.b.put(cp.b.cold, "done/w.bin", 5)
	cp.a.put(cp.a.fast, "back/w.bin"+del, 5)
	cp.toB.down = true
	cp.a.tier.recover(cp.a.ctx)
	if !cp.a.exists(cp.a.fast, "done/w.bin"+del) || !cp.a.exists(cp.a.fast, "back/w.bin"+del) || !cp.a.tier.recoverPending {
		t.Fatal("a removal was resolved without the peer")
	}
	cp.toB.down = false
	cp.model()
	if code, detail := cp.guard(); code != "" {
		t.Fatalf("guard: %s %s", code, detail)
	}
	if cp.a.exists(cp.a.fast, "done/w.bin"+del) || cp.a.exists(cp.a.fast, "back/w.bin"+del) || !cp.a.exists(cp.a.fast, "back/w.bin") || cp.a.tier.recoverPending {
		t.Error("the removals were not resolved before the move")
	}
}

func writeBytes(root, rel, s string) error {
	return os.WriteFile(filepath.Join(root, rel), []byte(s), 0o644)
}

// What a peer's unit being taken in left in the staging directory under the cold root, when this
// daemon stopped in the middle, is removed at start-up.
func TestTierRecoverRemovesAnIntakesStaging(t *testing.T) {
	t.Parallel()
	f := newTierFix(t, 100*domain.GiB)
	f.put(f.cold, stageDir+"/17a/m/w.bin", 5)
	f.put(f.cold, "kept/w.bin", 5)
	f.tier.recover(f.ctx)
	if f.exists(f.cold, stageDir) || !f.exists(f.cold, "kept/w.bin") {
		t.Error("the staging under the cold root is still there, or more went")
	}
}

// With cold storage on a peer, a unit is on_cold when the peer's listing has every file of it
// with the same size; a peer that cannot be asked leaves on_cold unknown (nil) and the view says
// why; a move makes the view again at once.
// The view is kept for unitViewTTL, so the test makes it again by forgetting its time.
func TestTierUnitViewOnColdFromThePeer(t *testing.T) {
	t.Parallel()
	cp := newColdPair(t)
	cp.model()                         // m/w.bin, 30 bytes, on a's fast root
	cp.a.put(cp.a.fast, "n/w.bin", 20) // n: on the peer with another size
	cp.a.put(cp.a.fast, "o/w.bin", 10) // o: not on the peer
	cp.b.put(cp.b.cold, "m/w.bin", 30)
	cp.b.put(cp.b.cold, "n/w.bin", 21)
	view := func() *domain.TierStatus {
		cp.a.tier.vmu.Lock()
		cp.a.tier.vAt = time.Time{}
		cp.a.tier.vmu.Unlock()
		return cp.a.tier.status(cp.a.ctx)
	}
	onCold := func(st *domain.TierStatus) map[string]bool {
		out := map[string]bool{}
		for _, u := range st.Units {
			if u.OnCold == nil {
				t.Errorf("%s: on_cold unknown while the peer answers", u.Rel)
				continue
			}
			out[u.Rel] = *u.OnCold
		}
		return out
	}
	unknown := func(st *domain.TierStatus) bool {
		for _, u := range st.Units {
			if u.OnCold != nil {
				return false
			}
		}
		return len(st.Units) > 0
	}
	st := view()
	if got := onCold(st); !got["m"] || got["n"] || got["o"] || len(got) != 3 {
		t.Errorf("on_cold: %v", got)
	}
	asked := cp.toB.count("units")
	cp.a.tier.status(cp.a.ctx) // within the view's time: not asked again
	if cp.toB.count("units") != asked {
		t.Error("the peer was asked again within the view's time")
	}
	cp.a.tier.record(cp.a.ctx, nil, domain.ModelMove{Unit: "x", Direction: domain.MoveRetire, Skipped: "a test"}) // a move
	if cp.a.tier.status(cp.a.ctx); cp.toB.count("units") != asked+1 {
		t.Error("a move did not make the view again")
	}
	cp.toB.down = true
	st = view()
	if !unknown(st) || !strings.Contains(strings.Join(st.Warnings, "\n"), "cold storage on store could not be asked") {
		t.Errorf("peer down: %+v %q", st.Units, st.Warnings)
	}
	cp.toB.down = false
	cp.b.mach.unmounted[volCold] = true
	if st = view(); !unknown(st) || !strings.Contains(strings.Join(st.Warnings, "\n"), "cold storage on store is unavailable") {
		t.Errorf("peer's cold storage away: %q", st.Warnings)
	}
}

// A loose file beside a variant (a draft model in a model folder with variants) is a unit of its
// own: the peer takes it though it is sent alone, it leaves the fast disk while the variant a job
// needs stays, the move says what was copied, and it is staged back from the peer under its own
// name (the peer holds it, though its cold root has no variant of the folder).
func TestTierRetireToAPeerALooseFileBesideAVariant(t *testing.T) {
	t.Parallel()
	cp := newColdPair(t)
	cp.a.put(cp.a.fast, "fam/q4/w.bin", 10)
	cp.a.put(cp.a.fast, "fam/draft.gguf", 30)
	cp.a.setAge(cp.a.fast, "fam", 5*time.Hour)
	want := sumOf(t, cp.a, cp.a.fast, "fam/draft.gguf")
	if code, detail := cp.a.tier.guard(cp.a.ctx, cp.a.job(domain.JobRunning, "fam/q4"), stepDisk); code != "" {
		t.Fatalf("guard: %s %s", code, detail)
	}
	cp.b.tier.waitIntakes()
	if cp.a.exists(cp.a.fast, "fam/draft.gguf") || !cp.a.exists(cp.a.fast, "fam/q4/w.bin") || sumOf(t, cp.b, cp.b.cold, "fam/draft.gguf") != want {
		t.Fatal("the loose file is not in the peer's cold storage alone, or the variant went")
	}
	mv := lastMove(t, cp.a)
	if mv.Unit != "fam/draft.gguf" || mv.Skipped != "" || mv.CopiedBytes == nil || *mv.CopiedBytes != 30 {
		t.Errorf("this machine's move: %+v", mv)
	}
	if in := lastMove(t, cp.b); in.Unit != "fam/draft.gguf" || in.Direction != domain.MoveIntake || in.CopiedBytes == nil || *in.CopiedBytes != 30 {
		t.Errorf("the peer's move: %+v", in)
	}
	if e, ok := cp.b.readManifest(cp.b.cold, "fam").File("draft.gguf"); !ok || e.SHA256 != want {
		t.Errorf("the peer's manifest: %+v", e)
	}
	// the view agrees with the intake on the unit: the loose file is on cold, the variant is not
	units, _, _ := cp.a.tier.unitView(cp.a.ctx)
	if len(units) != 1 || units[0].Rel != "fam/q4" || units[0].OnCold == nil || *units[0].OnCold {
		t.Errorf("view: %+v", units)
	}
	job := cp.a.jobWith(domain.JobPending, map[string]domain.FlagEdit{"--model": {Value: "fam/draft.gguf"}})
	if err := cp.a.tier.stage(cp.a.ctx, job); err != nil || sumOf(t, cp.a, cp.a.fast, "fam/draft.gguf") != want {
		t.Fatalf("stage back: %v", err)
	}
	if len(job.Run.Moves) != 1 || job.Run.Moves[0].Unit != "fam/draft.gguf" || job.Run.Moves[0].Skipped != "" || job.Run.Moves[0].CopiedBytes == nil || *job.Run.Moves[0].CopiedBytes != 30 {
		t.Errorf("stage moves: %+v", job.Run.Moves)
	}
	if cp.toA.count("hold") != 1 || cp.toB.count("hold") != 1 {
		t.Errorf("holds: on this machine %d, on the peer %d", cp.toA.count("hold"), cp.toB.count("hold"))
	}
}
