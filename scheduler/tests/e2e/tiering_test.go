package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Tiering over the real binary and the fake machine, which works on this host's directories:
// a fast models root (the engine's), a cold one, and volumes whose free space is their size
// less the files under them. The files are a few bytes; the volume is sized so that a step that
// expects 0.1 GiB on the fast volume needs 1.1 GiB free and 90 bytes of models are over it.
func tierDaemon(t *testing.T) (d *Daemon, fast, cold string) {
	t.Helper()
	return tierDaemonWith(t, NewDaemonDir(t), "{enabled: true, fast_root: models, cold_root: cold-models}", "")
}

// tierDaemonWith is tierDaemon for a daemon made by the caller, with its tiering block and more
// configuration (appended after the disk block).
func tierDaemonWith(t *testing.T, d *Daemon, tiering, more string) (_ *Daemon, fast, cold string) {
	t.Helper()
	fast, cold = filepath.Join(d.dir, "fast-models"), filepath.Join(d.dir, "cold-models")
	for _, p := range []string{fast, cold} {
		must(t, os.MkdirAll(p, 0o755))
	}
	cfg := filepath.Join(d.dir, "config", "nexus", "config.yaml")
	b, err := os.ReadFile(cfg)
	must(t, err)
	b = []byte(strings.Replace(string(b), "models_root_host: /path/to/models", "models_root_host: "+fast, 1)) // the llama-server engine's
	must(t, os.WriteFile(cfg, b, 0o600))
	vf, vc := filepath.Join(d.dir, "vol-fast"), filepath.Join(d.dir, "vol-cold")
	d.AppendConfig(fmt.Sprintf(`disk:
  volumes:
    - {name: fast, path: %s, min_free_gib: 1}
    - {name: cold, path: %s, min_free_gib: 0}
  model_roots:
    - {name: models, path: %s, volume: fast}
    - {name: cold-models, path: %s, volume: cold}
  scan_minutes: 15
  tiering: %s
%s`, vf, vc, fast, cold, tiering, more))
	must(t, os.WriteFile(filepath.Join(d.dir, "machine", "disk_free.json"),
		[]byte(fmt.Sprintf(`{%q:{"size_bytes":%d,"dir":%q},%q:{"size_bytes":%d,"dir":%q}}`, vf, int64(1181116007)+90, fast, vc, int64(100)<<30, cold)), 0o600))
	const ref = "localhost/llamacpp-image:12d47ba-r2"
	must(t, os.WriteFile(filepath.Join(d.dir, "machine", "images"), []byte(ref+" "+strings.Repeat("7c", 32)+"\n"), 0o600))
	return d, fast, cold
}

func tierPut(t *testing.T, root, rel string, n int, old bool) {
	t.Helper()
	p := filepath.Join(root, rel)
	must(t, os.MkdirAll(filepath.Dir(p), 0o755))
	must(t, os.WriteFile(p, []byte(strings.Repeat("x", n)), 0o644))
	if old {
		at := time.Now().Add(-48 * time.Hour)
		must(t, os.Chtimes(p, at, at))
		must(t, os.Chtimes(filepath.Dir(p), at, at))
	}
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

func tierJob(id, model string, disk bool) string {
	dsk := ""
	if disk {
		dsk = `"disk":{"volume":"fast","expect_gib":0.1},`
	}
	return `{"id":"` + id + `","owner":"e2e","priority":5,"server":{"engine":"llama-server","image_tag":"12d47ba-r2","flags":{"--model":"` + model +
		`"},"memory_gib":10},"steps":[{"tool":"fake",` + dsk + `"args":["exp1","--spans","2","--sleep","0.2"]}]}`
}

// A job whose model is only in cold storage has it staged before the engine starts, a step that
// checks the disk retires the idle model that has been used least (never the job's own), and the
// moves are on the job, in the disk status, in the command line and in the notices. A job whose
// model is nowhere fails with model_missing and no engine starts.
func TestTieringEndToEnd(t *testing.T) {
	d, fast, cold := tierDaemon(t)
	tierPut(t, fast, "old1/w.bin", 40, true)
	tierPut(t, fast, "old2/w.bin", 40, true)
	tierPut(t, cold, "fam/model-Q4.gguf", 30, false)
	d.Start()

	if code, body := d.API("POST", "/v1/jobs", tierJob("t1", "fam/model-Q4.gguf", true)); code != 201 {
		t.Fatalf("POST: %d %v", code, body)
	}
	j := d.WaitJob("t1", "done", "failed")
	if j["state"] != "done" {
		t.Fatalf("t1: %v %v %v", j["state"], j["error"], j["run"])
	}
	run := j["run"].(map[string]any)
	moves, _ := run["moves"].([]any)
	if len(moves) != 2 || run["staging"] != nil {
		t.Fatalf("moves: %v, staging %v", moves, run["staging"])
	}
	first, second := moves[0].(map[string]any), moves[1].(map[string]any)
	if first["direction"] != "stage" || first["unit"] != "fam" || first["bytes"] != 30.0 ||
		second["direction"] != "retire" || !strings.HasPrefix(second["unit"].(string), "old") || second["bytes"] != 40.0 {
		t.Errorf("moves: %v", moves)
	}
	retired := second["unit"].(string)
	if !exists(filepath.Join(fast, "fam", "model-Q4.gguf")) || !exists(filepath.Join(cold, "fam", "model-Q4.gguf")) {
		t.Error("fam is not on both disks")
	}
	if exists(filepath.Join(fast, retired)) || !exists(filepath.Join(cold, retired, "w.bin")) {
		t.Errorf("%s was not moved to cold storage", retired)
	}
	// the manifest of the retired model sits beside its folder, written by this daemon
	if b, err := os.ReadFile(filepath.Join(cold, retired+".sha256.json")); err != nil || !strings.Contains(string(b), `"tool": "nexus"`) || !strings.Contains(string(b), `"w.bin"`) || !strings.Contains(string(b), `"schema": 1`) {
		t.Errorf("manifest: %v\n%s", err, b)
	}
	for _, leftover := range []string{"fam/model-Q4.gguf.nexus-tmp", retired + "/w.bin.nexus-del", retired + "/w.bin.nexus-tmp"} {
		if exists(filepath.Join(fast, leftover)) || exists(filepath.Join(cold, leftover)) {
			t.Errorf("%s was left behind", leftover)
		}
	}

	_, disk := d.API("GET", "/v1/disk", "")
	tier, _ := disk["tiering"].(map[string]any)
	if tier == nil || tier["fast_root"] != "models" || tier["cold_root"] != "cold-models" || tier["settle_min"] != 15.0 || len(tier["recent_moves"].([]any)) != 2 {
		t.Errorf("tiering in /v1/disk: %v", disk["tiering"])
	}
	if us, _ := tier["units"].([]any); len(us) == 0 || tier["preview"] == true {
		t.Errorf("units in the status while tiering is on: %v preview %v", tier["units"], tier["preview"])
	}
	if out, code := d.CLI("disk"); code != 0 || !strings.Contains(out, "units on models in retire order") || !strings.Contains(out, "tiering: models move between models (fast) and cold-models (cold)") || !strings.Contains(out, "fam staged on the fast disk") || !strings.Contains(out, retired+" retired to cold storage") {
		t.Errorf("disk: %d %s", code, out)
	}
	if out, code := d.CLI("status", "t1"); code != 0 || !strings.Contains(out, "model fam staged on the fast disk") {
		t.Errorf("status t1: %d %s", code, out)
	}
	if b, _ := os.ReadFile(filepath.Join(d.dir, "ntfy.jsonl")); !strings.Contains(string(b), "retired to cold storage: "+retired) || !strings.Contains(string(b), "staged on the fast disk: fam") {
		t.Errorf("notices:\n%s", b)
	}

	// a model that is nowhere: the job fails before any engine starts
	starts := strings.Count(d.Machine("engine.log"), "start")
	if code, body := d.API("POST", "/v1/jobs", tierJob("t2", "ghost/x.gguf", false)); code != 201 {
		t.Fatalf("POST: %d %v", code, body)
	}
	j = d.WaitJob("t2", "done", "failed")
	run = j["run"].(map[string]any)
	if j["state"] != "failed" || j["error"] != "model_missing" || !strings.Contains(fmt.Sprint(run["error_detail"]), "ghost") {
		t.Errorf("t2: %v %v %v", j["state"], j["error"], run["error_detail"])
	}
	if got := strings.Count(d.Machine("engine.log"), "start"); got != starts {
		t.Errorf("an engine started for t2")
	}
}

// What a stop left in the middle of a move is resolved when the daemon starts: an unfinished copy
// is removed, a removal that was begun is finished when cold storage has the model.
func TestTieringRecoversAtStart(t *testing.T) {
	d, fast, cold := tierDaemon(t)
	tierPut(t, fast, "half/w.bin.nexus-tmp", 5, true)
	tierPut(t, fast, "gone/w.bin.nexus-del", 5, true)
	tierPut(t, cold, "gone/w.bin", 5, true)
	tierPut(t, fast, "keep/w.bin", 5, true)
	d.Start()
	deadline := time.Now().Add(20 * time.Second)
	for exists(filepath.Join(fast, "half")) || exists(filepath.Join(fast, "gone")) {
		if time.Now().After(deadline) {
			t.Fatalf("the leftovers stayed\n%s", d.Log())
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !exists(filepath.Join(fast, "keep", "w.bin")) || !exists(filepath.Join(cold, "gone", "w.bin")) {
		t.Error("a model went")
	}
	if !strings.Contains(d.Log(), "tiering recovery") {
		t.Errorf("the recovery was not logged:\n%s", d.Log())
	}
}

// A model that is only on another machine is staged from it: two real daemons, the store serving
// its cold root to the address of the other, the other staging with its copy command (the fake
// machine's "fakecopy") into a staging directory and checking the files itself. The store is only
// read, holds nothing afterwards, and shows a hold while one is taken. A daemon that serves
// nothing refuses the calls.
func TestTieringStageFromAPeer(t *testing.T) {
	store := NewDaemonDir(t)
	_, _, storeCold := tierDaemonWith(t, store, "{enabled: true, fast_root: models, cold_root: cold-models, serve: [cold]}", "peers:\n  accept_workers_from: [127.0.0.1]\n")
	tierPut(t, storeCold, "fam/model-Q4.gguf", 30, false)
	store.Start()

	user := NewDaemonDir(t)
	_, fast, _ := tierDaemonWith(t, user, "{enabled: true, fast_root: models, cold_root: cold-models, sources: [{peer: store, root: cold, copy: [fakecopy, \"{files_from}\", \"{src_root}\", \"{dst_root}\"], timeout_min: 30, stall_min: 5}]}",
		"peers:\n  list:\n    - {name: store, url: \"http://"+store.addr+"\"}\n")
	user.Start()

	// the store's calls, from an address it accepts
	code, listing := store.API("GET", "/v1/tier/units", "")
	units, _ := listing["units"].(map[string]any)["cold"].([]any)
	if code != 200 || len(units) != 1 || units[0].(map[string]any)["rel"] != "fam" {
		t.Fatalf("units: %d %v", code, listing)
	}
	if code, hold := store.API("POST", "/v1/tier/holds", `{"root":"cold","unit":"fam"}`); code != 201 {
		t.Fatalf("hold: %d %v", code, hold)
	} else {
		_, disk := store.API("GET", "/v1/disk", "")
		if h, _ := disk["tiering"].(map[string]any)["holds"].([]any); len(h) != 1 {
			t.Errorf("the hold is not in the disk status: %v", disk["tiering"])
		}
		if c, _ := store.API("POST", "/v1/tier/holds/"+hold["id"].(string)+"/heartbeat", `{}`); c != 200 {
			t.Errorf("heartbeat: %d", c)
		}
		store.API("DELETE", "/v1/tier/holds/"+hold["id"].(string), "")
		if c, _ := store.API("POST", "/v1/tier/holds/"+hold["id"].(string)+"/heartbeat", `{}`); c != 404 {
			t.Errorf("heartbeat of a released hold: %d", c)
		}
	}
	if code, _ := store.API("POST", "/v1/tier/sums", `{"root":"cold","files":["../../etc/passwd"]}`); code != 422 {
		t.Errorf("sums of an unlisted path: %d", code)
	}
	if code, _ := store.API("POST", "/v1/tier/sums", `{"root":"fast","files":["x"]}`); code != 422 {
		t.Errorf("sums of a root that is not served: %d", code)
	}
	// a daemon that serves nothing and accepts nobody refuses
	if code, _ := user.API("GET", "/v1/tier/units", ""); code != 403 {
		t.Errorf("a daemon that accepts nobody answered %d", code)
	}

	if code, body := user.API("POST", "/v1/jobs", tierJob("p1", "fam/model-Q4.gguf", false)); code != 201 {
		t.Fatalf("POST: %d %v", code, body)
	}
	j := user.WaitJob("p1", "done", "failed")
	if j["state"] != "done" {
		t.Fatalf("p1: %v %v %v\n%s", j["state"], j["error"], j["run"], user.Log())
	}
	moves, _ := j["run"].(map[string]any)["moves"].([]any)
	if len(moves) != 1 || moves[0].(map[string]any)["direction"] != "stage" || !strings.Contains(fmt.Sprint(moves[0].(map[string]any)["why"]), "from peer store cold") {
		t.Errorf("moves: %v", moves)
	}
	if b, err := os.ReadFile(filepath.Join(fast, "fam", "model-Q4.gguf")); err != nil || len(b) != 30 {
		t.Errorf("the model on this machine: %v", err)
	}
	if exists(filepath.Join(fast, ".nexus-stage")) || exists(filepath.Join(fast, "fam", "model-Q4.gguf.nexus-tmp")) {
		t.Error("the staging was left")
	}
	// the store was only read, and holds nothing now
	if log := store.Machine("tier"); strings.Contains(log, "copy ") || strings.Contains(log, "rename ") || strings.Contains(log, "remove ") {
		t.Errorf("the store's machine was written to:\n%s", log)
	}
	if !strings.Contains(user.Machine("tier"), "run 30m0s fakecopy ") {
		t.Errorf("the copy command did not run with its limit:\n%s", user.Machine("tier"))
	}
	_, disk := store.API("GET", "/v1/disk", "")
	if h, _ := disk["tiering"].(map[string]any)["holds"].([]any); len(h) != 0 {
		t.Errorf("a hold is left: %v", h)
	}
}

// With tiering off but both roots set, the disk status, the command line and the page preview
// what it would do: the units, why they are kept and the order the rest would be retired in. No
// copy, rename or removal runs and the files stay where they are.
func TestTieringPreviewWhileOff(t *testing.T) {
	dd := NewDaemonDir(t)
	// keep names one unit by its absolute path and one that is not there
	keep := filepath.Join(dd.dir, "fast-models", "newer") + ", not-there"
	d, fast, cold := tierDaemonWith(t, dd, "{enabled: false, fast_root: models, cold_root: cold-models, keep: ["+keep+"]}", "")
	tierPut(t, fast, "oldest/w.bin", 40, true)
	tierPut(t, fast, "newer/w.bin", 40, true)
	must(t, os.Chtimes(filepath.Join(fast, "newer/w.bin"), time.Now().Add(-24*time.Hour), time.Now().Add(-24*time.Hour)))
	tierPut(t, fast, "fresh/w.bin", 40, false)
	tierPut(t, cold, "elsewhere/w.bin", 30, false)
	d.Start()

	_, disk := d.API("GET", "/v1/disk", "")
	tier, _ := disk["tiering"].(map[string]any)
	if tier == nil || tier["preview"] != true {
		t.Fatalf("no preview in /v1/disk: %v", disk["tiering"])
	}
	units, _ := tier["units"].([]any)
	by := map[string]map[string]any{}
	var order []string
	for _, u := range units {
		m := u.(map[string]any)
		by[m["rel"].(string)] = m
		order = append(order, m["rel"].(string))
	}
	if len(units) != 3 || order[0] != "oldest" {
		t.Fatalf("units in order: %v", order)
	}
	if by["oldest"]["retire_order"] != 1.0 || by["newer"]["retire_order"] != 0.0 || !strings.Contains(by["newer"]["pin"].(string), "keep") || by["fresh"]["retire_order"] != 0.0 ||
		!strings.Contains(by["fresh"]["pin"].(string), "changed in the last") || by["oldest"]["bytes"] != 40.0 {
		t.Errorf("units: %v", units)
	}
	if w, _ := tier["warnings"].([]any); len(w) != 2 || !strings.Contains(w[0].(string), "baseline.models_root_host is not set") || w[1] != "keep entry not-there matches no unit on models" {
		t.Errorf("warnings: %v", tier["warnings"])
	}
	if out, code := d.CLI("disk"); code != 0 || !strings.Contains(out, "tiering warning: keep entry not-there matches no unit on models") || !strings.Contains(out, "tiering is off; preview") || !strings.Contains(out, "retire #1") || !strings.Contains(out, "kept: changed in the last") {
		t.Errorf("disk: %d %s", code, out)
	}
	for _, p := range []string{"oldest/w.bin", "newer/w.bin", "fresh/w.bin"} {
		if !exists(filepath.Join(fast, p)) || exists(filepath.Join(cold, p)) {
			t.Errorf("%s moved", p)
		}
	}
	if log := d.Machine("tier"); strings.TrimSpace(log) != "" {
		t.Errorf("the preview ran something:\n%s", log)
	}
}
