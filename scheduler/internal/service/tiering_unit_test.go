package service

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// rebuild makes the tierer again after the policy changed.
func (f *tierFix) rebuild() {
	f.tier = newTierer(Config{Policy: f.pol, Now: func() time.Time { return f.now }},
		Deps{Store: f.store, Machine: f.mach, Notifier: f.note, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, f.tier.disk, newChanges())
	f.tier.poll = time.Hour
}

func (f *tierFix) writeManifest(root, model, text string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(root, domain.ManifestName(model)), []byte(text), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

// The unit rule on a real listing: a file under the root, a model directory of files only, a
// split set at the root. A job that needs one shard keeps the whole set; the oldest unit that no
// job needs is retired whole, with the manifest beside it.
func TestTierUnitRuleFilesAndSplitSets(t *testing.T) {
	t.Parallel()
	setup := func() *tierFix {
		f := newTierFix(t, stepWant+90) // 120 bytes in use: 30 short
		f.put(f.fast, "solo.gguf", 40)
		f.put(f.fast, "set-00001-of-00002.gguf", 20)
		f.put(f.fast, "set-00002-of-00002.gguf", 20)
		f.put(f.fast, "d/a.gguf", 20)
		f.put(f.fast, "d/b.json", 20)
		f.setAge(f.fast, "solo.gguf", 5*time.Hour)
		f.setAge(f.fast, "set-00001-of-00002.gguf", 6*time.Hour)
		f.setAge(f.fast, "set-00002-of-00002.gguf", 6*time.Hour)
		f.setAge(f.fast, "d", 4*time.Hour)
		return f
	}
	// the set is the oldest, but a job needs its second shard: the file under the root goes
	f := setup()
	job := f.jobWith(domain.JobRunning, map[string]domain.FlagEdit{"--model": {Value: "set-00002-of-00002.gguf"}})
	if code, detail := f.tier.guard(f.ctx, job, stepDisk); code != "" {
		t.Fatalf("guard: %s %s", code, detail)
	}
	if f.exists(f.fast, "solo.gguf") || !f.exists(f.cold, "solo.gguf") || !f.exists(f.fast, "set-00001-of-00002.gguf") || !f.exists(f.fast, "set-00002-of-00002.gguf") || !f.exists(f.fast, "d/a.gguf") {
		t.Error("the file under the root is the unit that went")
	}
	// a root-level file has its manifest named after the file, beside it
	m := f.readManifest(f.cold, "solo.gguf")
	if e, ok := m.File("solo.gguf"); !ok || e.Size != 40 || m.Model != "solo.gguf" {
		t.Errorf("manifest of a file: %+v", m)
	}
	// nothing else needed: the whole set goes at once, never one shard
	g := setup()
	if code, detail := g.tier.guard(g.ctx, g.job(domain.JobRunning, "d"), stepDisk); code != "" {
		t.Fatalf("guard: %s %s", code, detail)
	}
	for _, s := range []string{"set-00001-of-00002.gguf", "set-00002-of-00002.gguf"} {
		if g.exists(g.fast, s) || !g.exists(g.cold, s) {
			t.Errorf("%s: fast %v, cold %v", s, g.exists(g.fast, s), g.exists(g.cold, s))
		}
	}
	if !g.exists(g.fast, "solo.gguf") || !g.exists(g.fast, "d/a.gguf") {
		t.Error("another unit went too")
	}
	// the set comes back whole when a job needs one shard
	job2 := g.jobWith(domain.JobPending, map[string]domain.FlagEdit{"--model": {Value: "set-00001-of-00002.gguf"}})
	if err := g.tier.stage(g.ctx, job2); err != nil {
		t.Fatal(err)
	}
	if !g.exists(g.fast, "set-00001-of-00002.gguf") || !g.exists(g.fast, "set-00002-of-00002.gguf") {
		t.Error("only one shard was staged")
	}
}

// A need that names one file inside a variant directory maps to the variant; hidden entries are
// never moved and never counted.
func TestTierNeedInsideAVariantAndHiddenEntries(t *testing.T) {
	t.Parallel()
	f := newTierFix(t, stepWant+90)
	f.put(f.fast, "fam/q4/m-00001-of-00002.gguf", 20)
	f.put(f.fast, "fam/q4/m-00002-of-00002.gguf", 20)
	f.put(f.fast, "fam/q8/m.gguf", 40)
	f.put(f.fast, "other/w.bin", 40)
	f.put(f.fast, ".cache/huge", 500)
	f.put(f.fast, "fam/.cache/blob", 500)
	f.setAge(f.fast, "fam/q4", 9*time.Hour)
	f.setAge(f.fast, "fam/q8", 8*time.Hour)
	f.setAge(f.fast, "other", 7*time.Hour)
	f.setAge(f.fast, ".cache", 20*time.Hour)
	f.setAge(f.fast, "fam/.cache", 20*time.Hour)
	// the job needs shard 2 of the oldest variant; the oldest hidden directory is not a candidate
	job := f.jobWith(domain.JobRunning, map[string]domain.FlagEdit{"--model": {Value: "fam/q4/m-00002-of-00002.gguf"}})
	if code, detail := f.tier.guard(f.ctx, job, &domain.StepDisk{Volume: "fast", ExpectGiB: 0.1}); code != domain.CodeDiskLow && code != "" {
		t.Fatalf("guard: %s %s", code, detail)
	}
	if !f.exists(f.fast, ".cache/huge") || !f.exists(f.fast, "fam/.cache/blob") {
		t.Error("a hidden entry was moved")
	}
	if !f.exists(f.fast, "fam/q4/m-00001-of-00002.gguf") || !f.exists(f.fast, "fam/q4/m-00002-of-00002.gguf") {
		t.Error("the needed variant was touched")
	}
	if f.exists(f.cold, ".cache") || f.exists(f.cold, "fam/.cache") {
		t.Error("a hidden entry reached cold storage")
	}
}

// A unit no job has used yet is as old as the newest file inside it, not as its directory: a
// download that finished a while ago is not retired first.
func TestTierLastUseStartsAtTheNewestFile(t *testing.T) {
	t.Parallel()
	f := threeModels(t)
	f.setAge(f.fast, "a", 2*time.Hour) // the newest files
	f.setAge(f.fast, "b", 4*time.Hour) // the oldest files
	f.setAge(f.fast, "c", 3*time.Hour)
	// the directory of a is ancient, which used to decide
	old := f.now.Add(-30 * 24 * time.Hour)
	if err := os.Chtimes(filepath.Join(f.fast, "a"), old, old); err != nil {
		t.Fatal(err)
	}
	if code, detail := f.tier.guard(f.ctx, f.job(domain.JobRunning, "z"), stepDisk); code != "" {
		t.Fatalf("guard: %s %s", code, detail)
	}
	if f.exists(f.fast, "b") || !f.exists(f.fast, "a") || !f.exists(f.fast, "c") {
		t.Errorf("a:%v b:%v c:%v", f.exists(f.fast, "a"), f.exists(f.fast, "b"), f.exists(f.fast, "c"))
	}
}

// A unit with any file changed within settle_min is never retired, whatever its directory says;
// settle_min is the configured number.
func TestTierSettleMin(t *testing.T) {
	t.Parallel()
	f := threeModels(t)
	for _, m := range []string{"a", "b", "c"} {
		f.setAge(f.fast, m, 5*time.Hour)
	}
	// b has one file that a download wrote a minute ago, in a directory of the same unit
	f.put(f.fast, "b/part.bin", 10)
	f.setAge(f.fast, "b/part.bin", time.Minute)
	f.setAge(f.fast, "a", 3*time.Hour)
	f.setAge(f.fast, "c", 2*time.Hour)
	if code, detail := f.tier.guard(f.ctx, f.job(domain.JobRunning, "z"), stepDisk); code != "" {
		t.Fatalf("guard: %s %s", code, detail)
	}
	if !f.exists(f.fast, "b/w.bin") || f.exists(f.fast, "a") {
		t.Errorf("b (writing) must stay and a (the oldest settled) go: a:%v b:%v", f.exists(f.fast, "a"), f.exists(f.fast, "b/w.bin"))
	}
	// 20 minutes is settled with settle_min 15 and not with 30
	for min, want := range map[int]bool{15: true, 30: false} {
		g := threeModels(t)
		for _, m := range []string{"a", "b", "c"} {
			g.setAge(g.fast, m, 20*time.Minute)
		}
		g.pol.Disk.Tiering.SettleMin = min
		g.rebuild()
		code, detail := g.tier.guard(g.ctx, g.job(domain.JobRunning, "z"), stepDisk)
		if (code == "") != want {
			t.Errorf("settle_min %d: %s %q", min, code, detail)
		}
		if !want && !strings.Contains(detail, "in the last 30 minutes") {
			t.Errorf("the detail does not say so: %q", detail)
		}
	}
}

// Cold storage that is not mounted: the step fails disk_unavailable with the reason, nothing is
// removed from the fast disk, and nothing is mounted without a command.
func TestTierColdAbsent(t *testing.T) {
	t.Parallel()
	f := threeModels(t)
	f.mach.unmounted[volCold] = true
	code, detail := f.tier.guard(f.ctx, f.job(domain.JobRunning, "z"), stepDisk)
	if code != domain.CodeDiskUnavailable || !strings.Contains(detail, "not mounted") || !strings.Contains(detail, "nothing was moved") {
		t.Errorf("guard: %s %q", code, detail)
	}
	for _, m := range []string{"a", "b", "c"} {
		if !f.exists(f.fast, m+"/w.bin") {
			t.Errorf("%s left the fast disk", m)
		}
	}
	if len(f.tierLines()) != 0 {
		t.Errorf("something ran: %v", f.tierLines())
	}
	// staging a model that is only in cold storage fails the same way, before anything moves
	g := newTierFix(t, 100*domain.GiB)
	g.put(g.cold, "m/w.bin", 10)
	g.put(g.fast, "here/w.bin", 10)
	g.mach.unmounted[volCold] = true
	err := g.tier.stage(g.ctx, g.job(domain.JobPending, "m"))
	var tf *tierFailure
	if !asTierFailure(err, &tf) || tf.code != domain.CodeDiskUnavailable || !strings.Contains(tf.detail, "m/w.bin") {
		t.Errorf("stage: %v", err)
	}
	// a model that is on the fast disk needs no look at cold storage
	if err := g.tier.stage(g.ctx, g.job(domain.JobPending, "here")); err != nil {
		t.Errorf("stage of a model on the fast disk: %v", err)
	}
}

// The mount command is run once when cold storage is not mounted, then the volume is looked at
// again: when it is there the step goes on; when it is not the step is refused and nothing
// was removed. Without a command nothing runs at all.
func TestTierMountCommand(t *testing.T) {
	t.Parallel()
	cmd := []string{"mount", "/mnt/cold"}
	f := threeModels(t)
	f.pol.Disk.Tiering.MountCommand = cmd
	f.rebuild()
	f.mach.unmounted[volCold] = true
	code, detail := f.tier.guard(f.ctx, f.job(domain.JobRunning, "z"), stepDisk)
	if code != domain.CodeDiskUnavailable || !strings.Contains(detail, "run once") || f.logHas("mount mount /mnt/cold") != 1 {
		t.Errorf("refused: %s %q, mounts %d", code, detail, f.logHas("mount"))
	}
	for _, m := range []string{"a", "b", "c"} {
		if !f.exists(f.fast, m+"/w.bin") {
			t.Errorf("%s left the fast disk", m)
		}
	}
	if len(f.tierLines()) != 1 {
		t.Errorf("only the mount may have run: %v", f.tierLines())
	}
	// a command that mounts it: run once, then the retire goes through
	g := threeModels(t)
	g.pol.Disk.Tiering.MountCommand = cmd
	g.rebuild()
	g.flag("mount.ok")
	g.mach.unmounted[volCold] = true
	if code, detail := g.tier.guard(g.ctx, g.job(domain.JobRunning, "z"), stepDisk); code != "" {
		t.Fatalf("after the mount: %s %s", code, detail)
	}
	if g.logHas("mount ") != 1 || g.logHas("copy") != 1 {
		t.Errorf("operations: %v", g.tierLines())
	}
	// the command is not run when the volume is there
	h := threeModels(t)
	h.pol.Disk.Tiering.MountCommand = cmd
	h.rebuild()
	if code, _ := h.tier.guard(h.ctx, h.job(domain.JobRunning, "z"), stepDisk); code != "" || h.logHas("mount ") != 0 {
		t.Errorf("mounted volume: %s, %v", code, h.tierLines())
	}
	// and the status says there is one
	if st := g.tier.status(g.ctx); !st.Mounts {
		t.Errorf("status: %+v", st)
	}
}

// The sums are made while the source is read, once: a retire of a unit that cold storage does
// not have never reads the fast copy again, and the copy is checked by reading the copy.
func TestTierHashesWhileCopying(t *testing.T) {
	t.Parallel()
	f := threeModels(t)
	f.setAge(f.fast, "a", 5*time.Hour)
	if code, detail := f.tier.guard(f.ctx, f.job(domain.JobRunning, "z"), stepDisk); code != "" {
		t.Fatalf("guard: %s %s", code, detail)
	}
	if n := f.logHas("sums " + f.fast); n != 0 {
		t.Errorf("the source was read again for its sums: %v", f.tierLines())
	}
	if n := f.logHas("sums " + f.cold); n != 1 {
		t.Errorf("the destination was not checked once: %v", f.tierLines())
	}
	m := f.readManifest(f.cold, "a")
	if e, ok := m.File("w.bin"); !ok || e.Size != 40 || len(e.SHA256) != 64 {
		t.Errorf("manifest entry: %+v", e)
	}
	if left, _ := filepath.Glob(filepath.Join(f.cold, "*"+domain.TierSuffixTmp)); len(left) != 0 {
		t.Errorf("a temporary file was left: %v", left)
	}
	if left, _ := filepath.Glob(filepath.Join(f.cold, "*.nexus-new")); len(left) != 0 {
		t.Errorf("a temporary manifest was left: %v", left)
	}
}

const operatorManifest = `{
 "files": {
  ".cache/huggingface/download/x.metadata": {"sha256": "ee", "size": 3},
  "q4/w.bin": {"sha256": "old", "size": 1},
  "q8/w.bin": {"sha256": "22", "size": 40, "mine": true}
 },
 "links": {"q8/latest": "w.bin"},
 "model": "fam",
 "provenance": {"from": "somewhere"},
 "schema": 1,
 "tool": "model_store"
}`

// Moving one unit changes only the entries under it: another unit's entries, the entries of
// hidden paths, the links of other units and fields that are not known stay as they were; the
// tool says nexus afterwards.
func TestTierManifestPartialUpdate(t *testing.T) {
	t.Parallel()
	f := newTierFix(t, stepWant+90)
	for _, v := range []string{"fam/q4", "fam/q8", "fam/q9"} {
		f.put(f.fast, v+"/w.bin", 40)
		f.setAge(f.fast, v, 3*time.Hour)
	}
	f.setAge(f.fast, "fam/q4", 5*time.Hour)
	f.writeManifest(f.cold, "fam", operatorManifest)
	job := f.jobWith(domain.JobRunning, map[string]domain.FlagEdit{"--model": {Value: "fam/q9/w.bin"}})
	if code, detail := f.tier.guard(f.ctx, job, stepDisk); code != "" {
		t.Fatalf("guard: %s %s", code, detail)
	}
	if f.exists(f.fast, "fam/q4") || !f.exists(f.cold, "fam/q4/w.bin") {
		t.Fatal("q4 was not retired")
	}
	b, err := os.ReadFile(filepath.Join(f.cold, "fam.sha256.json"))
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(b, &top); err != nil {
		t.Fatal(err)
	}
	m, err := domain.ParseManifest(b)
	if err != nil {
		t.Fatal(err)
	}
	var files map[string]map[string]any
	_ = json.Unmarshal(top["files"], &files)
	if files["q8/w.bin"]["sha256"] != "22" || files["q8/w.bin"]["mine"] != true {
		t.Errorf("another unit's entry changed: %v", files["q8/w.bin"])
	}
	if files[".cache/huggingface/download/x.metadata"]["sha256"] != "ee" {
		t.Errorf("a hidden entry changed: %v", files)
	}
	if e, _ := m.File("q4/w.bin"); e.SHA256 == "old" || e.Size != 40 {
		t.Errorf("the unit's entry was not updated: %+v", e)
	}
	if m.Links["q8/latest"] != "w.bin" || !strings.Contains(string(top["provenance"]), "somewhere") || m.Tool != "nexus" || m.Model != "fam" {
		t.Errorf("links %v, provenance %s, tool %q", m.Links, top["provenance"], m.Tool)
	}
	// an unreadable manifest is never overwritten: the unit stays where it is
	g := newTierFix(t, stepWant+90)
	g.put(g.fast, "a/w.bin", 40)
	g.put(g.fast, "b/w.bin", 40)
	g.put(g.fast, "c/w.bin", 40)
	for _, m := range []string{"a", "b", "c"} {
		g.setAge(g.fast, m, 3*time.Hour)
	}
	g.writeManifest(g.cold, "a", "this is not json")
	g.writeManifest(g.cold, "b", `{"schema": 7}`)
	code, detail := g.tier.guard(g.ctx, g.job(domain.JobRunning, "c"), stepDisk)
	if code != domain.CodeDiskLow || !strings.Contains(detail, "manifest") || !g.exists(g.fast, "a/w.bin") || !g.exists(g.fast, "b/w.bin") {
		t.Errorf("guard: %s %q", code, detail)
	}
	if b, _ := os.ReadFile(filepath.Join(g.cold, "a.sha256.json")); string(b) != "this is not json" {
		t.Errorf("an unreadable manifest was replaced: %q", b)
	}
}

// recSource is cold storage as a source that notes what it was asked: the stage-in goes
// through the tierSource interface, so another source (a peer) can stand in for it.
type recSource struct {
	*coldSide
	hashes []bool
}

func (r *recSource) Fetch(ctx context.Context, u domain.TierUnit, rels []string, dst string, nocow []string, hash bool, progress func(int64)) ([]domain.TierSum, error) {
	r.hashes = append(r.hashes, hash)
	return r.coldSide.Fetch(ctx, u, rels, dst, nocow, hash, progress)
}

// A stage-in takes the hashes of the manifest when it has every file at the size the source has,
// and checks the copy against them: a manifest that is wrong fails the stage-in, whatever the copy
// tool did. Without a manifest the sums are made while the source is read.
func TestTierStageTrustsTheManifest(t *testing.T) {
	t.Parallel()
	f := newTierFix(t, 100*domain.GiB)
	f.put(f.cold, "m/w.bin", 30)
	u := domain.TierUnits([]domain.TierFile{{Rel: "m/w.bin", Size: 30}})[0]
	// no manifest: the source is hashed while it is read
	src := &recSource{coldSide: f.tier.cold.(*coldSide)}
	if why, err := f.tier.stageOne(f.ctx, src, u, nil); err != nil || why != "" {
		t.Fatalf("stage: %q %v", why, err)
	}
	if len(src.hashes) != 1 || !src.hashes[0] || f.logHas("sums "+f.cold) != 0 {
		t.Errorf("no manifest: hashes %v, log %v", src.hashes, f.tierLines())
	}
	// with a manifest that fits: no hashing, the manifest's sums decide, cold storage is not read
	sum := func() string { // the right sha of the file
		sums, err := f.fm.Sums(f.ctx, f.cold, []string{"m/w.bin"})
		if err != nil {
			t.Fatal(err)
		}
		return sums[0].SHA256
	}
	good := sum()
	if err := os.RemoveAll(filepath.Join(f.fast, "m")); err != nil {
		t.Fatal(err)
	}
	f.writeManifest(f.cold, "m", `{"files": {"w.bin": {"sha256": "`+good+`", "size": 30}}, "model": "m", "schema": 1, "tool": "model_store"}`)
	before := f.logHas("sums " + f.cold)
	src = &recSource{coldSide: f.tier.cold.(*coldSide)}
	if why, err := f.tier.stageOne(f.ctx, src, u, nil); err != nil || why != "" {
		t.Fatalf("stage with a manifest: %q %v", why, err)
	}
	if len(src.hashes) != 1 || src.hashes[0] || f.logHas("sums "+f.cold) != before {
		t.Errorf("manifest: hashes %v, log %v", src.hashes, f.tierLines())
	}
	// a manifest with a wrong hash (the size fits): the stage-in fails and leaves nothing
	if err := os.RemoveAll(filepath.Join(f.fast, "m")); err != nil {
		t.Fatal(err)
	}
	f.writeManifest(f.cold, "m", `{"files": {"w.bin": {"sha256": "`+strings.Repeat("0", 64)+`", "size": 30}}, "model": "m", "schema": 1}`)
	why, err := f.tier.stageOne(f.ctx, &recSource{coldSide: f.tier.cold.(*coldSide)}, u, nil)
	if err != nil || !strings.Contains(why, "does not match") || f.exists(f.fast, "m") {
		t.Errorf("wrong manifest: %q %v", why, err)
	}
	// a manifest whose size does not fit is not trusted: the source is hashed
	f.writeManifest(f.cold, "m", `{"files": {"w.bin": {"sha256": "`+good+`", "size": 31}}, "model": "m", "schema": 1}`)
	src = &recSource{coldSide: f.tier.cold.(*coldSide)}
	if why, err := f.tier.stageOne(f.ctx, src, u, nil); err != nil || why != "" || len(src.hashes) != 1 || !src.hashes[0] {
		t.Errorf("stale manifest: %q %v %v", why, err, src.hashes)
	}
	// the copy tool going wrong is caught against the manifest as well
	if err := os.RemoveAll(filepath.Join(f.fast, "m")); err != nil {
		t.Fatal(err)
	}
	f.writeManifest(f.cold, "m", `{"files": {"w.bin": {"sha256": "`+good+`", "size": 30}}, "model": "m", "schema": 1}`)
	f.flag("corrupt.copy")
	if why, err := f.tier.stageOne(f.ctx, &recSource{coldSide: f.tier.cold.(*coldSide)}, u, nil); err != nil || !strings.Contains(why, "does not match") {
		t.Errorf("corrupt copy: %q %v", why, err)
	}
}

// A directory with the no-copy-on-write attribute on the fast disk is recorded in the manifest when
// the unit is retired, and made and marked again, before any data is written, when the unit
// is staged back.
func TestTierNoCowRoundTrip(t *testing.T) {
	t.Parallel()
	f := newTierFix(t, stepWant+90)
	for _, v := range []string{"fam/q4", "fam/q8", "fam/q9"} {
		f.put(f.fast, v+"/w.bin", 40)
		f.setAge(f.fast, v, 3*time.Hour)
	}
	f.setAge(f.fast, "fam/q4", 5*time.Hour)
	// the model folder and the variant have the attribute on the fast disk
	if err := os.WriteFile(filepath.Join(f.fakeDir, "nocow"), []byte(filepath.Join(f.fast, "fam")+"\n"+filepath.Join(f.fast, "fam/q4")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	job := f.jobWith(domain.JobRunning, map[string]domain.FlagEdit{"--model": {Value: "fam/q9/w.bin"}})
	if code, detail := f.tier.guard(f.ctx, job, stepDisk); code != "" {
		t.Fatalf("guard: %s %s", code, detail)
	}
	m := f.readManifest(f.cold, "fam")
	if len(m.NoCow) != 2 || m.NoCow[0] != "." && m.NoCow[1] != "." {
		t.Fatalf("recorded: %v", m.NoCow)
	}
	// the fast disk forgets the attribute with the directories (a new file system), then stage
	if err := os.Remove(filepath.Join(f.fakeDir, "nocow")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(f.fast, "fam")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.fakeDir, "tier"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	stageJob := f.jobWith(domain.JobPending, map[string]domain.FlagEdit{"--model": {Value: "fam/q4/w.bin"}})
	if err := f.tier.stage(f.ctx, stageJob); err != nil {
		t.Fatal(err)
	}
	lines := f.tierLines()
	var nocows []string
	copyAt := -1
	for i, l := range lines {
		if strings.HasPrefix(l, "nocow ") {
			nocows = append(nocows, strings.TrimPrefix(l, "nocow "))
		}
		if strings.HasPrefix(l, "copy ") && copyAt < 0 {
			copyAt = i
		}
	}
	if len(nocows) != 2 || nocows[0] != filepath.Join(f.fast, "fam") || nocows[1] != filepath.Join(f.fast, "fam/q4") {
		t.Fatalf("directories prepared: %v (%v)", nocows, lines)
	}
	if copyAt < 2 {
		t.Errorf("the attribute was set after the copy began: %v", lines)
	}
	if !f.exists(f.fast, "fam/q4/w.bin") {
		t.Error("the unit was not staged")
	}
	// the attribute is gone from the manifest when the unit goes back without it
	if got, _ := f.fm.NoCowDirs(f.ctx, f.fast, []string{"fam", "fam/q4", "fam/q8"}); len(got) != 2 {
		t.Errorf("attribute on the fast disk: %v", got)
	}
}

// A disk without the attribute (the machine reports none) keeps the manifest free of the field
// and the stage-in does not try.
func TestTierNoCowQuietWhereUnsupported(t *testing.T) {
	t.Parallel()
	f := threeModels(t)
	f.setAge(f.fast, "a", 5*time.Hour)
	if code, detail := f.tier.guard(f.ctx, f.job(domain.JobRunning, "z"), stepDisk); code != "" {
		t.Fatalf("guard: %s %s", code, detail)
	}
	b, _ := os.ReadFile(filepath.Join(f.cold, "a.sha256.json"))
	if strings.Contains(string(b), "nocow") {
		t.Errorf("manifest: %s", b)
	}
	if err := f.tier.stage(f.ctx, f.jobWith(domain.JobPending, map[string]domain.FlagEdit{"--model": {Value: "a/w.bin"}})); err != nil {
		t.Fatal(err)
	}
	if f.logHas("nocow") != 0 {
		t.Errorf("a directory was prepared: %v", f.tierLines())
	}
}

// Paths in disk.tiering.keep (the baseline's models) are never retired, even the oldest, by the
// same unit rule as a job's needs: one shard inside a variant keeps the variant.
func TestTierKeepIsNeverRetired(t *testing.T) {
	t.Parallel()
	f := threeModels(t)
	f.setAge(f.fast, "a", 9*time.Hour) // the oldest
	f.setAge(f.fast, "b", 4*time.Hour)
	f.pol.Disk.Tiering.Keep = []string{"a/w.bin"}
	f.rebuild()
	if code, detail := f.tier.guard(f.ctx, f.job(domain.JobRunning, "z"), stepDisk); code != "" {
		t.Fatalf("guard: %s %s", code, detail)
	}
	if !f.exists(f.fast, "a/w.bin") || f.exists(f.fast, "b") {
		t.Errorf("a:%v b:%v", f.exists(f.fast, "a/w.bin"), f.exists(f.fast, "b"))
	}
}

// A manifest over the cap is not written and the move says so; the unit stays on the fast disk.
func TestTierManifestOverTheCap(t *testing.T) {
	t.Parallel()
	f := threeModels(t)
	f.tier.maxManifest = 100 // tiny: a manifest of one file is over it
	code, detail := f.tier.guard(f.ctx, f.job(domain.JobRunning, "z"), stepDisk)
	if code != domain.CodeDiskLow || !strings.Contains(detail, "manifest over 16 MiB") || !f.exists(f.fast, "a/w.bin") {
		t.Errorf("guard: %s %q", code, detail)
	}
	st := f.tier.status(f.ctx)
	if len(st.Recent) == 0 || !strings.Contains(st.Recent[0].Skipped, "manifest over 16 MiB") {
		t.Errorf("recent: %+v", st.Recent)
	}
}
