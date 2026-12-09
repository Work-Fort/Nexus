package service_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// tierEnv is an engine queue whose models live in two directories of this host: a fast one
// (the engine's models root) and a cold one, each on a volume whose free space is its size less
// what the files under it hold, with tiering on. A step that expects 0.1 GiB on the fast volume
// needs 1.1 GiB free; the volume is 90 bytes above that, so each model of 40 bytes counts.
type tierEnv struct {
	*env
	fast, cold string
}

func newTierEnv(t *testing.T) *tierEnv {
	t.Helper()
	e := engineEnv(t)
	te := &tierEnv{env: e, fast: filepath.Join(e.dir, "models"), cold: filepath.Join(e.dir, "cold")}
	for _, d := range []string{te.fast, te.cold} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	volFast, volCold := filepath.Join(e.dir, "vol-fast"), filepath.Join(e.dir, "vol-cold")
	e.cfg.Policy.Engines[domain.EngineLlamaServer].ModelsRootHost = te.fast
	e.cfg.Policy.Disk = domain.DiskSettings{
		Volumes:     []domain.DiskVolume{{Name: "fast", Path: volFast, MinFreeGiB: 1}, {Name: "cold", Path: volCold, MinFreeGiB: 0}},
		Roots:       []domain.DiskRoot{{Name: "models", Path: te.fast, Volume: "fast"}, {Name: "cold-models", Path: te.cold, Volume: "cold"}},
		ScanMinutes: 15,
		Tiering:     domain.DiskTiering{Enabled: true, FastRoot: "models", ColdRoot: "cold-models"},
	}
	e.write("disk_free.json", fmt.Sprintf(`{%q:{"size_bytes":%d,"dir":%q},%q:{"size_bytes":%d,"dir":%q}}`,
		volFast, int64(1181116007)+90, te.fast, volCold, int64(100)<<30, te.cold))
	e.build()
	return te
}

func (te *tierEnv) put(root, rel string, n int) {
	te.t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		te.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(strings.Repeat("x", n)), 0o644); err != nil {
		te.t.Fatal(err)
	}
}

func (te *tierEnv) exists(root, rel string) bool {
	_, err := os.Lstat(filepath.Join(root, rel))
	return err == nil
}

func (te *tierEnv) old(root, rel string) {
	te.t.Helper()
	at := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(filepath.Join(root, rel), at, at); err != nil {
		te.t.Fatal(err)
	}
}

// A job whose model is only in cold storage has it staged before its engine starts: the
// record shows the move, no staging is left on it, and the engine ran.
func TestTierJobStagesItsModel(t *testing.T) {
	t.Parallel()
	te := newTierEnv(t)
	te.put(te.cold, "fam/m-Q4.gguf", 30)
	te.add("llama", eng1, 5, "--spans", "3", "--sleep", "0.2")
	te.run(te.queueEmpty, nil)
	j := te.job("llama")
	eq(t, "state", j.State, domain.JobDone)
	if len(j.Run.Moves) != 1 || j.Run.Moves[0].Direction != domain.MoveStage || j.Run.Moves[0].Unit != "fam" || j.Run.Moves[0].Bytes != 30 {
		t.Errorf("moves: %+v", j.Run.Moves)
	}
	if j.Run.Staging != nil {
		t.Errorf("staging was left: %+v", j.Run.Staging)
	}
	if !te.exists(te.fast, "fam/m-Q4.gguf") || !te.exists(te.cold, "fam/m-Q4.gguf") {
		t.Error("the model is not on both disks")
	}
	if te.engineCount("start") != 1 {
		t.Errorf("engine log: %v", te.engineLog())
	}
	if d := te.disk(); d.Tiering == nil || len(d.Tiering.Recent) != 1 || d.Tiering.Recent[0].Unit != "fam" {
		t.Errorf("disk status: %+v", d.Tiering)
	}
	if !strings.Contains(strings.Join(te.note.titles(), "\n"), "staged on the fast disk: fam") {
		t.Errorf("notices: %v", te.note.titles())
	}
}

// A model on neither disk fails the job with model_missing before the baseline server is
// touched: no engine starts and nothing is restored.
func TestTierJobFailsWhenAModelIsNowhere(t *testing.T) {
	t.Parallel()
	te := newTierEnv(t)
	te.add("llama", eng1, 5, "--spans", "3")
	before := te.unitSHA()
	te.run(te.queueEmpty, nil)
	j := te.job("llama")
	eq(t, "state", j.State, domain.JobFailed)
	eq(t, "error", j.Error, domain.CodeModelMissing)
	if !strings.Contains(j.Run.ErrorDetail, "fam") || te.engineCount("start") != 0 || te.engineCount("stop") != 0 {
		t.Errorf("detail %q, engine log %v", j.Run.ErrorDetail, te.engineLog())
	}
	if te.unitSHA() != before || te.read("restarts") != "" {
		t.Error("the baseline server was touched")
	}
	if te.halted() != "" {
		t.Errorf("halted: %s", te.halted())
	}
	for _, s := range j.Run.Steps {
		eq(t, "step outcome", s.Outcome, domain.OutcomeSkipped)
	}
}

// A job whose model is there and a step that checks the disk: the least recently used model
// that no job needs is retired to cold storage, and the step runs.
func TestTierStepRetiresForItsDiskCheck(t *testing.T) {
	t.Parallel()
	te := newTierEnv(t)
	for _, m := range []string{"fam", "idle1", "idle2"} {
		f := "/w.bin"
		if m == "fam" {
			f = "/m-Q4.gguf" // what the job's model flag names
		}
		te.put(te.fast, m+f, 40)
		te.old(te.fast, m+f)
	}
	doc := strings.Replace(te.doc("llama", eng1, 5, "fake", "--spans", "2"), `"args":`, `"disk":{"volume":"fast","expect_gib":0.1},"args":`, 1)
	te.submit(doc)
	te.run(te.queueEmpty, nil)
	j := te.job("llama")
	if j.State != domain.JobDone {
		t.Fatalf("state %v, error %q, detail %q", j.State, j.Error, j.Run.ErrorDetail)
	}
	var moved []string
	for _, m := range j.Run.Moves {
		moved = append(moved, m.Direction+":"+m.Unit)
	}
	if len(moved) != 1 || !strings.HasPrefix(moved[0], "retire:idle") {
		t.Errorf("moves: %v", moved)
	}
	if !te.exists(te.fast, "fam/m-Q4.gguf") {
		t.Error("the job's own model was retired")
	}
	if te.exists(te.fast, "idle1/w.bin") == te.exists(te.fast, "idle2/w.bin") {
		t.Error("exactly one idle model should have gone")
	}
}

// A stop in the middle of a move is resolved when the daemon starts, before any job.
func TestTierRecoversAtStart(t *testing.T) {
	t.Parallel()
	te := newTierEnv(t)
	te.put(te.fast, "half/w.bin"+domain.TierSuffixTmp, 5)
	te.put(te.fast, "done/w.bin"+domain.TierSuffixDel, 5)
	te.put(te.cold, "done/w.bin", 5)
	te.run(func() bool {
		return !te.exists(te.fast, "half") && !te.exists(te.fast, "done")
	}, nil)
	if !te.exists(te.cold, "done/w.bin") {
		t.Error("the cold copy went")
	}
}
