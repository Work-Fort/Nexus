package service

import (
	"context"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/machine"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// tierMach is the fake machine with free space computed from the files under each volume's
// model root: a volume has a capacity in bytes and what is free is the capacity less the bytes
// of the files under its root. Tiny files stand for models, so nothing big is ever written.
type tierMach struct {
	domain.Machine
	caps      map[string]int64  // volume path -> capacity
	roots     map[string]string // volume path -> the directory whose files fill it
	unmounted map[string]bool
}

// Mount is the fake's, and it also mounts the cold volume of this wrapper when the fake's
// mount.ok switch is on.
func (m *tierMach) Mount(ctx context.Context, argv []string) error {
	err := m.Machine.Mount(ctx, argv)
	if err == nil {
		delete(m.unmounted, volCold)
	}
	return err
}

func (m *tierMach) Free(_ context.Context, paths []string) ([]domain.VolumeFree, error) {
	out := make([]domain.VolumeFree, len(paths))
	for i, p := range paths {
		if m.unmounted[p] {
			out[i] = domain.VolumeFree{Path: p, NotMounted: true}
			continue
		}
		var used int64
		_ = filepath.WalkDir(m.roots[p], func(_ string, d os.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				if info, e := d.Info(); e == nil {
					used += info.Size()
				}
			}
			return nil
		})
		out[i] = domain.VolumeFree{Path: p, SizeBytes: m.caps[p], UsedBytes: used, FreeBytes: m.caps[p] - used}
	}
	return out, nil
}

type sink struct {
	mu     sync.Mutex
	titles []string
}

func (s *sink) Notify(_ context.Context, n domain.Notification) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.titles = append(s.titles, n.Title)
	return nil
}

func (s *sink) got() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.titles...)
}

type tierFix struct {
	t            *testing.T
	fast, cold   string
	fm           *machine.Fake
	fakeDir      string
	mach         *tierMach
	store        domain.Store
	note         *sink
	tier         *tierer
	pol          *domain.Policy
	now          time.Time
	ctx          context.Context
	fastCap, cap int64
}

const (
	volFast = "/vol-fast"
	volCold = "/vol-cold"
)

// stepWant is what a step that expects 0.1 GiB needs free on a volume whose minimum is 1 GiB.
var stepWant = int64(math.Ceil(1.1 * float64(domain.GiB)))

// newTierFix makes a fast and a cold root, a fast volume with the given capacity above the
// bytes in use and a cold volume with room to spare, and a tierer over them. The clock is an
// hour ahead of the files, so no unit counts as changed a moment ago.
func newTierFix(t *testing.T, fastCap int64) *tierFix {
	t.Helper()
	dir := t.TempDir()
	f := &tierFix{t: t, fast: filepath.Join(dir, "fast"), cold: filepath.Join(dir, "cold"), fakeDir: filepath.Join(dir, "machine"), ctx: context.Background(), fastCap: fastCap}
	for _, d := range []string{f.fast, f.cold, f.fakeDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var err error
	if f.fm, err = machine.NewFake(f.fakeDir); err != nil {
		t.Fatal(err)
	}
	f.mach = &tierMach{Machine: f.fm, caps: map[string]int64{volFast: fastCap, volCold: 100 * domain.GiB},
		roots: map[string]string{volFast: f.fast, volCold: f.cold}, unmounted: map[string]bool{}}
	if f.store, err = sqlite.Open(filepath.Join(dir, "ls.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.store.Close() })
	f.pol = testkit.Policy(1)
	f.pol.Engines[domain.EngineLlamaServer].ModelsRootHost = f.fast
	f.pol.Disk = domain.DiskSettings{
		Volumes: []domain.DiskVolume{{Name: "fast", Path: volFast, MinFreeGiB: 1}, {Name: "cold", Path: volCold, MinFreeGiB: 0}},
		Roots:   []domain.DiskRoot{{Name: "models", Path: f.fast, Volume: "fast"}, {Name: "cold-models", Path: f.cold, Volume: "cold"}},
		Tiering: domain.DiskTiering{Enabled: true, FastRoot: "models", ColdRoot: "cold-models"},
	}
	f.note = &sink{}
	f.now = time.Now().Add(time.Hour)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := Config{Policy: f.pol, Now: func() time.Time { return f.now }}
	deps := Deps{Store: f.store, Machine: f.mach, Notifier: f.note, Log: log}
	disk := &diskWatch{set: f.pol.Disk, rd: f.mach, store: f.store, note: f.note, topic: "t", log: log, changes: newChanges()}
	f.tier = newTierer(cfg, deps, disk, newChanges())
	f.tier.poll = time.Hour // a copy of a few bytes is over long before the first read of progress
	return f
}

// put writes a file of n bytes under root.
func (f *tierFix) put(root, rel string, n int) {
	f.t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(strings.Repeat(rel[:1], n)), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *tierFix) exists(root, rel string) bool {
	_, err := os.Lstat(filepath.Join(root, rel))
	return err == nil
}

// job stores a job of the llama engine that needs the given models (as --model and --draft-model).
func (f *tierFix) job(state domain.JobState, models ...string) *domain.Job {
	f.t.Helper()
	flags := map[string]domain.FlagEdit{}
	for i, m := range models {
		name := "--model"
		if i == 1 {
			name = "--draft-model"
		}
		flags[name] = domain.FlagEdit{Value: m + "/w.bin"}
	}
	return f.jobWith(state, flags)
}

func (f *tierFix) jobWith(state domain.JobState, flags map[string]domain.FlagEdit) *domain.Job {
	f.t.Helper()
	j := &domain.Job{Owner: "o", Spec: domain.JobSpec{Owner: "o", Server: domain.ServerSpec{Engine: domain.EngineLlamaServer, ImageTag: "v1", Flags: flags}}}
	if err := f.store.CreateJob(f.ctx, j); err != nil {
		f.t.Fatal(err)
	}
	if state != domain.JobPending {
		if err := f.store.SetJobState(f.ctx, j.ID, state); err != nil {
			f.t.Fatal(err)
		}
	}
	return j
}

func (f *tierFix) tierLog() []string {
	b, _ := os.ReadFile(filepath.Join(f.fakeDir, "tier"))
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if l != "" {
			out = append(out, strings.Fields(l)[0])
		}
	}
	return out
}

func (f *tierFix) flag(name string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.fakeDir, name), nil, 0o600); err != nil {
		f.t.Fatal(err)
	}
}

// setAge makes every file under root/rel, and the directories, that old (the files' times
// decide what a unit's last use is when no job has used it).
func (f *tierFix) setAge(root, rel string, age time.Duration) {
	f.t.Helper()
	at := f.now.Add(-age)
	_ = filepath.WalkDir(filepath.Join(root, rel), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if e := os.Chtimes(p, at, at); e != nil {
				f.t.Fatal(e)
			}
		}
		return nil
	})
	if err := os.Chtimes(filepath.Join(root, rel), at, at); err != nil {
		f.t.Fatal(err)
	}
}

// tierLines is the log of the fake machine's operations, whole lines.
func (f *tierFix) tierLines() []string {
	b, _ := os.ReadFile(filepath.Join(f.fakeDir, "tier"))
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

// logHas counts the lines of the operations log that start with prefix.
func (f *tierFix) logHas(prefix string) int {
	n := 0
	for _, l := range f.tierLines() {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n
}

// threeModels puts a, b and c on the fast disk, 40 bytes each, on a volume where one
// retirement brings a step that expects 0.1 GiB to its floor.
func threeModels(t *testing.T) *tierFix {
	f := newTierFix(t, stepWant+90) // 120 bytes in use: 30 short of the floor
	for _, m := range []string{"a", "b", "c"} {
		f.put(f.fast, m+"/w.bin", 40)
		f.setAge(f.fast, m, 3*time.Hour)
	}
	return f
}

var stepDisk = &domain.StepDisk{Volume: "fast", ExpectGiB: 0.1}

// A step whose disk check fails retires the least recently used model that no job needs,
// copies it first and removes it last, and the step then passes.
func TestTierGuardRetiresLeastRecentlyUsed(t *testing.T) {
	t.Parallel()
	f := threeModels(t)
	f.setAge(f.fast, "a", 5*time.Hour) // oldest
	f.setAge(f.fast, "b", 4*time.Hour)
	job := f.job(domain.JobRunning, "c")
	if code, detail := f.tier.guard(f.ctx, job, stepDisk); code != "" {
		t.Fatalf("guard: %s %s", code, detail)
	}
	if f.exists(f.fast, "a") || !f.exists(f.fast, "b") || !f.exists(f.fast, "c") || !f.exists(f.cold, "a/w.bin") {
		t.Errorf("fast has a:%v b:%v c:%v, cold has a:%v", f.exists(f.fast, "a"), f.exists(f.fast, "b"), f.exists(f.fast, "c"), f.exists(f.cold, "a/w.bin"))
	}
	if got := strings.Join(f.tierLog(), " "); got != "copy sums rename rename remove" {
		t.Errorf("operations: %s (the copy goes first, then its check, the removal last)", got)
	}
	if f.exists(f.cold, "a"+domain.TierSuffixTmp) || f.exists(f.fast, "a"+domain.TierSuffixDel) {
		t.Error("a temporary name was left")
	}
	// recorded on the job, in the recent moves, and posted
	got, _ := f.store.GetJob(f.ctx, job.ID)
	if len(got.Run.Moves) != 1 || got.Run.Moves[0].Unit != "a" || got.Run.Moves[0].Direction != domain.MoveRetire || got.Run.Moves[0].Bytes != 40 || got.Run.Moves[0].Skipped != "" {
		t.Errorf("moves on the job: %+v", got.Run.Moves)
	}
	if got.Run.Staging != nil {
		t.Errorf("staging was left on the job: %+v", got.Run.Staging)
	}
	if st := f.tier.status(f.ctx); st == nil || len(st.Recent) != 1 || st.Recent[0].Unit != "a" || st.FastRoot != "models" || st.SettleMin != 15 || st.Mounts {
		t.Errorf("status: %+v", st)
	}
	if n := f.note.got(); len(n) != 1 || !strings.Contains(n[0], "retired to cold storage: a") {
		t.Errorf("notices: %v", n)
	}
}

// A model that was used lately outlives one that was not, whatever the age of its files.
func TestTierStampDecidesOverFileAge(t *testing.T) {
	t.Parallel()
	f := threeModels(t)
	f.setAge(f.fast, "a", 5*time.Hour) // the oldest files, but a job used it a minute ago
	f.setAge(f.fast, "b", 4*time.Hour)
	f.tier.stamp(f.ctx, &domain.Job{Spec: domain.JobSpec{Server: domain.ServerSpec{Engine: domain.EngineLlamaServer, Flags: map[string]domain.FlagEdit{"--model": {Value: "a/w.bin"}}}}})
	job := f.job(domain.JobRunning, "c")
	if code, detail := f.tier.guard(f.ctx, job, stepDisk); code != "" {
		t.Fatalf("guard: %s %s", code, detail)
	}
	if !f.exists(f.fast, "a") || f.exists(f.fast, "b") {
		t.Errorf("a:%v b:%v", f.exists(f.fast, "a"), f.exists(f.fast, "b"))
	}
}

// A model that a pending, running or paused job needs is never retired, in either lane; when
// everything left is needed the step fails as before, with the reason.
func TestTierNeverRetiresWhatAJobNeeds(t *testing.T) {
	t.Parallel()
	f := threeModels(t)
	f.job(domain.JobPending, "a")
	f.job(domain.JobPaused, "b")
	f.job(domain.JobRunning, "c")
	code, detail := f.tier.guard(f.ctx, f.job(domain.JobRunning, "c"), stepDisk)
	if code != domain.CodeDiskLow || !strings.Contains(detail, "fast: ") || !strings.Contains(detail, "3 needed by queued jobs") || !strings.Contains(detail, "could not free enough") {
		t.Errorf("guard: %s %q", code, detail)
	}
	if got := f.tierLog(); len(got) != 0 {
		t.Errorf("something ran: %v", got)
	}
	for _, m := range []string{"a", "b", "c"} {
		if !f.exists(f.fast, m+"/w.bin") {
			t.Errorf("%s was retired", m)
		}
	}
	// a job that has ended needs nothing
	f2 := threeModels(t)
	f2.job(domain.JobDone, "a")
	f2.job(domain.JobFailed, "b")
	f2.job(domain.JobCancelled, "c")
	if code, detail := f2.tier.guard(f2.ctx, f2.job(domain.JobRunning, "z"), stepDisk); code != "" {
		t.Errorf("ended jobs pin models: %s %s", code, detail)
	}
}

// A unit with a file changed within settle_min is not touched: a download may still be adding files.
func TestTierLeavesRecentlyChangedAlone(t *testing.T) {
	t.Parallel()
	f := threeModels(t)
	for _, m := range []string{"a", "b", "c"} {
		f.setAge(f.fast, m, time.Minute)
	}
	code, detail := f.tier.guard(f.ctx, f.job(domain.JobRunning, "z"), stepDisk)
	if code != domain.CodeDiskLow || !strings.Contains(detail, "3 with a file changed in the last 15 minutes") {
		t.Errorf("guard: %s %q", code, detail)
	}
	if len(f.tierLog()) != 0 {
		t.Errorf("something ran: %v", f.tierLog())
	}
}

// A step that passes its check, or declares another volume, or runs without tiering, moves
// nothing.
func TestTierGuardLeavesAlone(t *testing.T) {
	t.Parallel()
	f := newTierFix(t, 100*domain.GiB)
	f.put(f.fast, "a/w.bin", 40)
	if code, detail := f.tier.guard(f.ctx, f.job(domain.JobRunning, "a"), stepDisk); code != "" {
		t.Errorf("room enough: %s %s", code, detail)
	}
	code, _ := f.tier.guard(f.ctx, f.job(domain.JobRunning, "a"), &domain.StepDisk{Volume: "cold", ExpectGiB: 1000})
	if code != domain.CodeDiskLow {
		t.Errorf("the cold volume is not tiered: %s", code)
	}
	if code, _ := f.tier.guard(f.ctx, f.job(domain.JobRunning, "a"), nil); code != "" {
		t.Errorf("no declaration: %s", code)
	}
	if len(f.tierLog()) != 0 {
		t.Errorf("something ran: %v", f.tierLog())
	}
	off := threeModels(t)
	off.pol.Disk.Tiering.Enabled = false
	off.tier = newTierer(Config{Policy: off.pol}, Deps{Store: off.store, Machine: off.mach, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, off.tier.disk, newChanges())
	if code, _ := off.tier.guard(off.ctx, off.job(domain.JobRunning, "c"), stepDisk); code != domain.CodeDiskLow || len(off.tierLog()) != 0 {
		t.Errorf("tiering off: %s %v", code, off.tierLog())
	}
}

// A copy that does not match is not trusted: the original stays, nothing is put in place and
// no temporary name is left; the next model is tried.
func TestTierVerifyFailureKeepsTheOriginal(t *testing.T) {
	t.Parallel()
	f := threeModels(t)
	f.setAge(f.fast, "a", 5*time.Hour)
	f.flag("corrupt.copy")
	code, detail := f.tier.guard(f.ctx, f.job(domain.JobRunning, "z"), stepDisk)
	if code != domain.CodeDiskLow || !strings.Contains(detail, "does not match the original") {
		t.Errorf("guard: %s %q", code, detail)
	}
	for _, m := range []string{"a", "b", "c"} {
		if !f.exists(f.fast, m+"/w.bin") || f.exists(f.cold, m) || f.exists(f.cold, m+domain.TierSuffixTmp) {
			t.Errorf("%s: fast %v, cold %v, tmp %v", m, f.exists(f.fast, m+"/w.bin"), f.exists(f.cold, m), f.exists(f.cold, m+domain.TierSuffixTmp))
		}
	}
}

func TestTierFailedCopyKeepsTheOriginal(t *testing.T) {
	t.Parallel()
	f := threeModels(t)
	f.flag("fail.copy")
	code, detail := f.tier.guard(f.ctx, f.job(domain.JobRunning, "z"), stepDisk)
	if code != domain.CodeDiskLow || !strings.Contains(detail, "the copy failed") {
		t.Errorf("guard: %s %q", code, detail)
	}
	if !f.exists(f.fast, "a/w.bin") || f.exists(f.cold, "a") {
		t.Error("the original is not intact")
	}
}

// A copy already in cold storage that is the same is not copied again; one that differs is never
// replaced, and that model stays on the fast disk.
func TestTierColdCopies(t *testing.T) {
	t.Parallel()
	f := threeModels(t)
	f.setAge(f.fast, "a", 5*time.Hour)
	f.setAge(f.fast, "b", 4*time.Hour)
	f.put(f.cold, "a/w.bin", 40) // the same bytes as the fast copy
	f.put(f.cold, "b/w.bin", 39) // not the same
	if code, detail := f.tier.guard(f.ctx, f.job(domain.JobRunning, "c"), stepDisk); code != "" {
		t.Fatalf("guard: %s %s", code, detail)
	}
	if f.exists(f.fast, "a") {
		t.Error("a is still on the fast disk")
	}
	for _, op := range f.tierLog() {
		if op == "copy" {
			t.Errorf("a copy was made: %v", f.tierLog())
		}
	}
	if mv := lastMove(t, f); mv.Unit != "a" || mv.CopiedBytes == nil || *mv.CopiedBytes != 0 || mv.Bytes != 40 {
		t.Errorf("the move: %+v", mv)
	}
	// the different one: skipped, never replaced, and the step fails when nothing else is left
	g := threeModels(t)
	g.put(g.cold, "a/w.bin", 39)
	g.put(g.cold, "b/w.bin", 39)
	g.put(g.cold, "c/w.bin", 39)
	code, detail := g.tier.guard(g.ctx, g.job(domain.JobRunning, "z"), stepDisk)
	if code != domain.CodeDiskLow || !strings.Contains(detail, "a different copy") {
		t.Errorf("guard: %s %q", code, detail)
	}
	if b, _ := os.ReadFile(filepath.Join(g.cold, "a", "w.bin")); len(b) != 39 || !g.exists(g.fast, "a/w.bin") {
		t.Error("the cold copy was replaced or the original removed")
	}
}

// Cold storage with less room than the floor leaves is not filled; a cold volume that is not
// mounted refuses with disk_unavailable.
func TestTierColdVolume(t *testing.T) {
	t.Parallel()
	f := threeModels(t)
	f.pol.Disk.Volumes[1].MinFreeGiB = 0
	f.mach.caps[volCold] = 30 // models of 40 bytes do not fit
	code, detail := f.tier.guard(f.ctx, f.job(domain.JobRunning, "z"), stepDisk)
	if code != domain.CodeDiskLow || !strings.Contains(detail, "cold storage would be left with") {
		t.Errorf("small cold: %s %q", code, detail)
	}
	g := threeModels(t)
	g.mach.unmounted[volCold] = true
	code, detail = g.tier.guard(g.ctx, g.job(domain.JobRunning, "z"), stepDisk)
	if code != domain.CodeDiskUnavailable || !strings.HasPrefix(detail, "cold: not mounted at /vol-cold") || !strings.Contains(detail, "no mount command") || len(g.tierLog()) != 0 {
		t.Errorf("unmounted: %s %q %v", code, detail, g.tierLog())
	}
}

// A model on the fast disk already needs no move; one only in cold storage is copied back,
// checked and put in place, with cold storage left as it was.
func TestTierStageFromCold(t *testing.T) {
	t.Parallel()
	f := newTierFix(t, 100*domain.GiB)
	f.put(f.fast, "have/w.bin", 10)
	f.put(f.cold, "gone/w.bin", 30)
	job := f.job(domain.JobPending, "have", "gone")
	if err := f.tier.stage(f.ctx, job); err != nil {
		t.Fatal(err)
	}
	if !f.exists(f.fast, "gone/w.bin") || !f.exists(f.cold, "gone/w.bin") || f.exists(f.fast, "gone"+domain.TierSuffixTmp) {
		t.Error("the model was not staged cleanly")
	}
	if got := strings.Join(f.tierLog(), " "); got != "copy sums rename" {
		t.Errorf("operations: %s", got)
	}
	if len(job.Run.Moves) != 1 || job.Run.Moves[0].Direction != domain.MoveStage || job.Run.Moves[0].Unit != "gone" || job.Run.Moves[0].Bytes != 30 || job.Run.Moves[0].CopiedBytes == nil || *job.Run.Moves[0].CopiedBytes != 30 {
		t.Errorf("moves: %+v", job.Run.Moves)
	}
	if job.Run.Staging != nil {
		t.Errorf("staging: %+v", job.Run.Staging)
	}
	if n := f.note.got(); len(n) != 1 || !strings.Contains(n[0], "staged on the fast disk: gone") {
		t.Errorf("notices: %v", n)
	}
	// everything is there now: a second stage runs nothing
	if err := f.tier.stage(f.ctx, job); err != nil || len(f.tierLog()) != 3 {
		t.Errorf("second stage: %v %v", err, f.tierLog())
	}
}

// A loose file retired beside a variant that stayed is staged back alone, under its own name: in
// cold storage, which holds no variant of the folder, the folder would be one unit of its loose
// files.
func TestTierStageALooseFileBesideAVariant(t *testing.T) {
	t.Parallel()
	f := newTierFix(t, 100*domain.GiB)
	f.put(f.fast, "fam/q4/w.bin", 10)
	f.put(f.cold, "fam/draft.gguf", 30)
	f.put(f.cold, "fam/mmproj.gguf", 20)
	job := f.jobWith(domain.JobPending, map[string]domain.FlagEdit{"--model": {Value: "fam/q4/w.bin"}, "--draft-model": {Value: "fam/draft.gguf"}})
	if err := f.tier.stage(f.ctx, job); err != nil {
		t.Fatal(err)
	}
	if !f.exists(f.fast, "fam/draft.gguf") || f.exists(f.fast, "fam/mmproj.gguf") {
		t.Error("not the loose file alone")
	}
	if len(job.Run.Moves) != 1 || job.Run.Moves[0].Unit != "fam/draft.gguf" || job.Run.Moves[0].Bytes != 30 {
		t.Errorf("moves: %+v", job.Run.Moves)
	}
}

// Staging that needs room retires another model first, never one the job itself needs.
func TestTierStageRetiresForRoom(t *testing.T) {
	t.Parallel()
	f := newTierFix(t, int64(1)<<30+100) // floor 1 GiB, 100 bytes of models
	f.put(f.fast, "old/w.bin", 50)
	f.put(f.fast, "mine/w.bin", 50)
	f.setAge(f.fast, "old", 5*time.Hour)
	f.setAge(f.fast, "mine", 9*time.Hour) // older, but the job needs it
	f.put(f.cold, "wanted/w.bin", 40)
	job := f.job(domain.JobInstalling, "mine", "wanted")
	if err := f.tier.stage(f.ctx, job); err != nil {
		t.Fatal(err)
	}
	if f.exists(f.fast, "old") || !f.exists(f.fast, "mine/w.bin") || !f.exists(f.fast, "wanted/w.bin") || !f.exists(f.cold, "old/w.bin") {
		t.Errorf("old:%v mine:%v wanted:%v cold old:%v", f.exists(f.fast, "old"), f.exists(f.fast, "mine/w.bin"), f.exists(f.fast, "wanted/w.bin"), f.exists(f.cold, "old/w.bin"))
	}
	if len(job.Run.Moves) != 2 || job.Run.Moves[0].Direction != domain.MoveRetire || job.Run.Moves[1].Direction != domain.MoveStage {
		t.Errorf("moves: %+v", job.Run.Moves)
	}
	// with nothing to retire the job fails with disk_low
	g := newTierFix(t, int64(1)<<30+60)
	g.put(g.fast, "mine/w.bin", 50)
	g.put(g.cold, "wanted/w.bin", 40)
	err := g.tier.stage(g.ctx, g.job(domain.JobInstalling, "mine", "wanted"))
	var tf *tierFailure
	if !asTierFailure(err, &tf) || tf.code != domain.CodeDiskLow || !strings.Contains(tf.detail, "wanted needs") {
		t.Errorf("no room: %v", err)
	}
}

func asTierFailure(err error, into **tierFailure) bool {
	f, ok := err.(*tierFailure)
	if ok {
		*into = f
	}
	return ok
}

// A model that is on neither disk fails the job with model_missing, before anything moves.
func TestTierStageModelMissing(t *testing.T) {
	t.Parallel()
	f := newTierFix(t, 100*domain.GiB)
	f.put(f.cold, "have-cold/w.bin", 10)
	job := f.job(domain.JobPending, "have-cold", "nowhere")
	err := f.tier.stage(f.ctx, job)
	var tf *tierFailure
	if !asTierFailure(err, &tf) || tf.code != domain.CodeModelMissing || !strings.Contains(tf.detail, "nowhere") || strings.Contains(tf.detail, "have-cold") {
		t.Fatalf("stage: %v", err)
	}
	if len(f.tierLog()) != 0 || f.exists(f.fast, "have-cold") {
		t.Errorf("something moved: %v", f.tierLog())
	}
	// the job's own failure carries the detail
	job2 := f.job(domain.JobPending, "nowhere")
	jf := asFailure(job2, f.tier.stage(f.ctx, job2))
	if e, ok := jf.(*domain.JobFailure); !ok || e.Code != domain.CodeModelMissing || !strings.Contains(job2.Run.ErrorDetail, "nowhere") {
		t.Errorf("failure: %v, detail %q", jf, job2.Run.ErrorDetail)
	}
}

// A copy that fails its check while staging fails the job and leaves nothing behind.
func TestTierStageVerifyFailure(t *testing.T) {
	t.Parallel()
	f := newTierFix(t, 100*domain.GiB)
	f.put(f.cold, "m/w.bin", 30)
	f.flag("corrupt.copy")
	err := f.tier.stage(f.ctx, f.job(domain.JobPending, "m"))
	var tf *tierFailure
	if !asTierFailure(err, &tf) || tf.code != domain.CodeTierFailed || !strings.Contains(tf.detail, "does not match") {
		t.Fatalf("stage: %v", err)
	}
	if f.exists(f.fast, "m") || f.exists(f.fast, "m"+domain.TierSuffixTmp) || !f.exists(f.cold, "m/w.bin") {
		t.Error("a half copy was left, or the cold copy is gone")
	}
}

// An engine whose models are not on the fast root, and a job without an engine, need nothing.
func TestTierNeeds(t *testing.T) {
	t.Parallel()
	f := newTierFix(t, 100*domain.GiB)
	spec := f.job(domain.JobPending, "x", "y").Spec.Server
	if got := strings.Join(f.tier.needs(spec), ","); got != "x/w.bin,y/w.bin" {
		t.Errorf("needs: %s", got)
	}
	if got := f.tier.needs(domain.ServerSpec{}); got != nil {
		t.Errorf("baseline job: %v", got)
	}
	f.pol.Engines[domain.EngineLlamaServer].ModelsRootHost = "/somewhere/else"
	if got := f.tier.needs(spec); got != nil {
		t.Errorf("another root: %v", got)
	}
	if err := f.tier.stage(f.ctx, f.job(domain.JobPending, "x")); err != nil {
		t.Errorf("stage for another root: %v", err)
	}
}

// What a stop in the middle of a move left is resolved before the queue starts.
func TestTierRecover(t *testing.T) {
	t.Parallel()
	f := newTierFix(t, 100*domain.GiB)
	tmp, del := domain.TierSuffixTmp, domain.TierSuffixDel
	// an unfinished copy on either side
	f.put(f.fast, "half/w.bin"+tmp, 5)
	f.put(f.cold, "half2/w.bin"+tmp, 5)
	// a removal begun, cold storage has the file: finished
	f.put(f.fast, "done/w.bin"+del, 5)
	f.put(f.cold, "done/w.bin", 5)
	// a removal begun, the file nowhere else: put back
	f.put(f.fast, "back/w.bin"+del, 5)
	// a removal begun while the file is on the fast disk too and not in cold storage: left alone
	f.put(f.fast, "odd/w.bin", 5)
	f.put(f.fast, "odd/w.bin"+del, 5)
	// ordinary models stay
	f.put(f.fast, "keep/w.bin", 5)
	// what a copy command from a peer left in its staging directory, and the list of its files
	f.put(f.fast, stageDir+"/17a/m/w.bin", 5)
	f.put(f.fast, stageDir+"/17a.files", 5)
	f.tier.recover(f.ctx)
	if f.exists(f.fast, stageDir) {
		t.Error("the staging directory a stopped copy left is still there")
	}
	for rel, want := range map[string]bool{
		"half": false, "done": false, "back/w.bin" + del: false, "back/w.bin": true,
		"odd/w.bin": true, "odd/w.bin" + del: true, "keep/w.bin": true,
	} {
		if got := f.exists(f.fast, rel); got != want {
			t.Errorf("fast %s: %v, want %v", rel, got, want)
		}
	}
	if f.exists(f.cold, "half2") || !f.exists(f.cold, "done/w.bin") {
		t.Error("the cold side is wrong")
	}
	// with cold storage not mounted a removal that was begun is left alone, an unfinished copy
	// on the fast disk still goes, and the mount command is never run by recovery
	g := newTierFix(t, 100*domain.GiB)
	g.pol.Disk.Tiering.MountCommand = []string{"mount", "/x"}
	g.tier = newTierer(Config{Policy: g.pol, Now: func() time.Time { return g.now }}, Deps{Store: g.store, Machine: g.mach, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, g.tier.disk, newChanges())
	g.put(g.fast, "half/w.bin"+tmp, 5)
	g.put(g.fast, "d/w.bin"+del, 5)
	g.mach.unmounted[volCold] = true
	g.tier.recover(g.ctx)
	if g.exists(g.fast, "half") || !g.exists(g.fast, "d/w.bin"+del) || g.logHas("mount") != 0 {
		t.Error("recovery with cold storage away")
	}
	// with no staging directory nothing is removed for it
	if g.logHas("remove "+g.fast+" "+stageDir) != 0 {
		t.Error("a staging directory that is not there was removed")
	}
}

// The list of recent moves keeps the last twenty.
func TestTierRecentMovesAreBounded(t *testing.T) {
	t.Parallel()
	f := newTierFix(t, 100*domain.GiB)
	for i := 0; i < maxTierMoves+5; i++ {
		f.tier.record(f.ctx, nil, domain.ModelMove{Unit: string(rune('a' + i)), Direction: domain.MoveRetire})
	}
	st := f.tier.status(f.ctx)
	if len(st.Recent) != maxTierMoves || st.Recent[0].Unit != "f" {
		t.Errorf("recent: %d, first %q", len(st.Recent), st.Recent[0].Unit)
	}
	if (*tierer)(nil).status(f.ctx) != nil {
		t.Error("a nil tierer has a status")
	}
}

// Inside a model directory each variant directory is a unit: one of them is retired, the
// others and the model directory stay.
func TestTierVariantUnits(t *testing.T) {
	t.Parallel()
	f := newTierFix(t, stepWant+90)
	for _, m := range []string{"fam/a", "fam/b", "fam/c"} {
		f.put(f.fast, m+"/w.bin", 40)
		f.setAge(f.fast, m, 3*time.Hour)
	}
	f.setAge(f.fast, "fam/a", 5*time.Hour)
	job := f.jobWith(domain.JobRunning, map[string]domain.FlagEdit{"--model": {Value: "fam/c/w.bin"}})
	if code, detail := f.tier.guard(f.ctx, job, stepDisk); code != "" {
		t.Fatalf("guard: %s %s", code, detail)
	}
	if f.exists(f.fast, "fam/a") || !f.exists(f.fast, "fam/b") || !f.exists(f.fast, "fam/c") || !f.exists(f.cold, "fam/a/w.bin") {
		t.Error("the unit is fam/a, not fam")
	}
	// the manifest sits beside the model folder, named after it, and holds the path in the folder
	m := f.readManifest(f.cold, "fam")
	if _, ok := m.File("a/w.bin"); !ok || m.Model != "fam" || m.Tool != "nexus" {
		t.Errorf("manifest: %+v", m)
	}
}

// readManifest reads <root>/<model>.sha256.json.
func (f *tierFix) readManifest(root, model string) *domain.ModelManifest {
	f.t.Helper()
	b, err := os.ReadFile(filepath.Join(root, domain.ManifestName(model)))
	if err != nil {
		f.t.Fatal(err)
	}
	m, err := domain.ParseManifest(b)
	if err != nil {
		f.t.Fatal(err)
	}
	return m
}
