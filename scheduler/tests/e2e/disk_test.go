package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const gib = int64(1) << 30

// The Disk panel over the real binary and the fake machine: its disk_free.json and
// disk_scan.json stand for the machine's filesystems and model directories.

func (d *Daemon) setFree(root, cold int64) {
	d.t.Helper()
	free := func(f int64) map[string]int64 {
		return map[string]int64{"size_bytes": 2000 * gib, "used_bytes": 2000*gib - f, "free_bytes": f}
	}
	b, _ := json.Marshal(map[string]any{"/": free(root), "/mnt/cold": free(cold)})
	must(d.t, os.WriteFile(filepath.Join(d.dir, "machine", "disk_free.json"), b, 0o600))
}

// diskDaemon is a daemon that watches two volumes (root: minimum 60 GiB, cold: 100 GiB) and
// one model root with an unfinished download, not yet started.
func diskDaemon(t *testing.T, rootFree, coldFree int64) *Daemon {
	t.Helper()
	d := NewDaemonDir(t)
	cfg := filepath.Join(d.dir, "config", "nexus", "config.yaml")
	b, err := os.ReadFile(cfg)
	must(t, err)
	disk := `disk:
  volumes:
    - {name: root, path: /, min_free_gib: 60}
    - {name: cold, path: /mnt/cold, min_free_gib: 100}
  model_roots:
    - {name: models, path: /models}
    - {name: cold-models, path: /mnt/cold/models}
  scan_minutes: 15
`
	must(t, os.WriteFile(cfg, append(b, []byte(disk)...), 0o600))
	d.setFree(rootFree, coldFree)
	scan := map[string]any{"/models": map[string]any{
		"total_bytes": 480 * gib,
		"models": []any{
			map[string]any{"name": "Qwen3.5-27B-Instruct", "bytes": 400 * gib, "newest": "2026-11-20T10:00:00Z", "variants": []any{
				map[string]any{"name": "BF16", "bytes": 300 * gib}, map[string]any{"name": "Q4_K_M", "bytes": 100 * gib}}},
			map[string]any{"name": "DeepSeek-V4.1-Flash", "bytes": 80 * gib, "variants": []any{}},
		},
		"partials": map[string]any{"count": 2, "bytes": 256 * gib, "cache_bytes": 257 * gib, "largest": []any{
			map[string]any{"path": "Qwen3.5-27B-Instruct/.cache/huggingface/download/shard-0001.safetensors.incomplete", "bytes": 200 * gib, "mtime": "2026-11-01T08:00:00Z"},
			map[string]any{"path": "Big Model/.cache/huggingface/download/x.incomplete", "bytes": 56 * gib, "mtime": "2026-10-01T08:00:00Z"},
		}},
	}}
	sb, _ := json.Marshal(scan)
	must(t, os.WriteFile(filepath.Join(d.dir, "machine", "disk_scan.json"), sb, 0o600))
	return d
}

func (d *Daemon) waitDisk(what string, ok func(m map[string]any) bool) map[string]any {
	d.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		code, m := d.API("GET", "/v1/disk", "")
		if code == 200 && ok(m) {
			return m
		}
		if time.Now().After(deadline) {
			d.t.Fatalf("disk never reached: %s (last %d %v)\n%s", what, code, m, d.Log())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func scanned(m map[string]any) bool {
	s, _ := m["scan"].(map[string]any)
	return s["at"] != nil && s["scanning"] == false
}

// GET /v1/disk and "nexus disk" show the volumes, the models and the partials; "--rescan"
// measures again and waits; a second rescan during a scan is refused; and the warning for the
// low root volume is posted once.
func TestDiskOverRESTAndCLI(t *testing.T) {
	d := diskDaemon(t, 44*gib, 500*gib)
	d.Start()
	m := d.waitDisk("the first scan", scanned)
	if m["enabled"] != true || m["scan_minutes"] != 15.0 || m["read_at"] == nil {
		t.Fatalf("status: %v", m)
	}
	vols := m["volumes"].([]any)
	root, cold := vols[0].(map[string]any), vols[1].(map[string]any)
	if root["name"] != "root" || root["path"] != "/" || root["status"] != "low" || root["free_bytes"] != float64(44*gib) || root["min_free_bytes"] != float64(60*gib) ||
		root["size_bytes"] != float64(2000*gib) || root["used_bytes"] != float64(1956*gib) || cold["status"] != "ok" || cold["min_free_gib"] != 100.0 {
		t.Errorf("volumes: %v", vols)
	}
	roots := m["model_roots"].([]any)
	mr := roots[0].(map[string]any)
	models := mr["models"].([]any)
	first := models[0].(map[string]any)
	part := mr["partials"].(map[string]any)
	if mr["name"] != "models" || mr["path"] != "/models" || mr["total_bytes"] != float64(480*gib) || len(models) != 2 || first["name"] != "Qwen3.5-27B-Instruct" || len(first["variants"].([]any)) != 2 ||
		part["count"] != 2.0 || part["bytes"] != float64(256*gib) || part["cache_bytes"] != float64(257*gib) || len(part["largest"].([]any)) != 2 {
		t.Errorf("model root: %v", mr)
	}
	// the second root is not in the fake machine: an error, not a failure of the scan
	if r2 := roots[1].(map[string]any); r2["name"] != "cold-models" || r2["error"] != "not a directory" {
		t.Errorf("the missing root: %v", r2)
	}
	if _, q := d.API("GET", "/v1/queue", ""); len(q["disk"].([]any)) != 2 {
		t.Errorf("the queue state has no disk lines: %v", q["disk"])
	}

	out, code := d.CLI("disk")
	if code != 0 {
		t.Fatalf("disk: %d %s", code, out)
	}
	for _, want := range []string{"root", "low", "44.0 GiB", "2.0 TiB", "cold", "ok", "60 GiB", "model root models (/models): 480.0 GiB in 2 models",
		"Qwen3.5-27B-Instruct", "BF16", "partials: 2 files, 256.0 GiB (.cache directories: 257.0 GiB)", "shard-0001.safetensors.incomplete", "cold-models", "not a directory", "scan: "} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}
	if out, code := d.CLI("disk", "--json"); code != 0 || !strings.Contains(out, `"free_bytes":47244640256`) {
		t.Errorf("--json: %d %s", code, out)
	}
	if out, code := d.CLI("disk", "--bogus"); code == 0 || !strings.Contains(out, "unknown flag") {
		t.Errorf("unknown flag: %d %s", code, out)
	}

	// --rescan measures again and waits for it
	scansBefore := len(strings.Fields(d.Machine("scans")))
	if out, code := d.CLI("disk", "--rescan"); code != 0 || !strings.Contains(out, "scan: ") || strings.Contains(out, "scan: running") {
		t.Fatalf("--rescan: %d %s", code, out)
	}
	if n := len(strings.Fields(d.Machine("scans"))); n != scansBefore+1 {
		t.Errorf("scans %d -> %d", scansBefore, n)
	}

	// a rescan during a scan is refused with "already scanning"; the held scan ends when released
	hold := filepath.Join(d.dir, "machine", "hold.scan")
	must(t, os.WriteFile(hold, nil, 0o600))
	if code, got := d.API("POST", "/v1/disk/scan", ""); code != 202 || got["scan"].(map[string]any)["scanning"] != true {
		t.Fatalf("POST scan: %d %v", code, got)
	}
	code, got := d.API("POST", "/v1/disk/scan", "")
	if code != 409 || !strings.Contains(fmt.Sprint(got), "already scanning") {
		t.Errorf("second POST scan: %d %v", code, got)
	}
	if out, code := d.CLI("disk", "--rescan"); code == 0 || !strings.Contains(out, "already scanning") {
		t.Errorf("--rescan during a scan: %d %s", code, out)
	}
	must(t, os.Remove(hold))
	d.waitDisk("the held scan to end", scanned)

	// one warning for the root volume, none for cold; the root is the only low volume
	n := titles(t, d)
	if n["nexus disk low: root 44 GiB free, minimum 60 GiB"] != 1 {
		t.Errorf("posts: %v", n)
	}
	for title := range n {
		if strings.Contains(title, "cold") {
			t.Errorf("a post names cold: %s", title)
		}
	}
	// the metrics carry the numbers
	if _, text := d.scrape(t); !strings.Contains(text, `nexus_disk_free_bytes{volume="root"} 4.7244640256e+10`) ||
		!strings.Contains(text, `nexus_disk_partials_bytes{root="models"} 2.74877906944e+11`) || !strings.Contains(text, "nexus_disk_scan_seconds ") ||
		!strings.Contains(text, "nexus_disk_low_refusals_total 0") {
		t.Errorf("metrics: %v", metricLines(text, "nexus_disk"))
	}
}

// diskStepJob is a job of one step of the fake tool that declares a disk need.
func diskStepJob(id, disk string) string {
	extra := ""
	if disk != "" {
		extra = `,"disk":` + disk
	}
	return fmt.Sprintf(`{"id":%q,"owner":"e2e","steps":[{"tool":"fake","args":["exp1","--spans","1"]%s},{"tool":"fake","args":["exp1","--spans","1"]}]}`, id, extra)
}

// A job whose step declares more than the volume can take is refused with disk_low and the
// numbers; later steps are skipped; the baseline is back. With room it runs, and a step without
// the field is never checked.
func TestDiskLowRefusesAJob(t *testing.T) {
	d := diskDaemon(t, 500*gib, 180*gib)
	d.Start()
	d.waitDisk("the first reading", func(m map[string]any) bool { return m["read_at"] != nil })

	if code, out := d.API("POST", "/v1/jobs", diskStepJob("too-big", `{"volume":"cold","expect_gib":120}`)); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	job := d.WaitJob("too-big", "done", "failed")
	if job["state"] != "failed" || job["error"] != "disk_low" {
		t.Fatalf("job: %v", job)
	}
	_, steps := d.API("GET", "/v1/jobs/too-big", "")
	run := steps["run"].(map[string]any)
	want := "cold: 180 GiB free, the step expects 120 GiB, which would leave 60 GiB, below the 100 GiB minimum"
	if run["error_detail"] != want {
		t.Errorf("error_detail %v, want %q", run["error_detail"], want)
	}
	rs := run["steps"].([]any)
	if rs[0].(map[string]any)["outcome"] != "failed" || rs[0].(map[string]any)["error"] != "disk_low" || rs[1].(map[string]any)["outcome"] != "skipped" {
		t.Errorf("steps: %v", rs)
	}
	d.WaitQueue("the baseline back", baselineIdle)
	// the list and the history carry the detail
	_, list := d.API("GET", "/v1/jobs?state=failed", "")
	if s := fmt.Sprint(list); !strings.Contains(s, "below the 100 GiB minimum") {
		t.Errorf("the job list lacks the detail: %s", s)
	}
	if _, text := d.scrape(t); !strings.Contains(text, "nexus_disk_low_refusals_total 1") {
		t.Errorf("the refusal is not counted: %v", metricLines(text, "nexus_disk"))
	}

	// the same job with room, and one with no declaration on the nearly full volume
	d.setFree(500*gib, 400*gib)
	d.API("POST", "/v1/jobs", diskStepJob("fits", `{"volume":"cold","expect_gib":120}`))
	if job := d.WaitJob("fits", "done", "failed"); job["state"] != "done" {
		t.Errorf("a step with room: %v", job)
	}
	d.setFree(500*gib, 5*gib)
	d.API("POST", "/v1/jobs", diskStepJob("undeclared", ""))
	if job := d.WaitJob("undeclared", "done", "failed"); job["state"] != "done" {
		t.Errorf("a step without a declaration: %v", job)
	}

	// a document with an unknown volume, or a number out of range, is refused at submit
	for _, bad := range []string{`{"volume":"scratch","expect_gib":5}`, `{"volume":"cold","expect_gib":0}`, `{"volume":"cold","expect_gib":100001}`, `{"volume":"cold"}`} {
		if code, out := d.API("POST", "/v1/jobs", diskStepJob("bad", bad)); code != 422 && code != 400 {
			t.Errorf("submit %s: %d %v", bad, code, out)
		}
	}
	if out, code := d.CLI("format"); code != 0 || !strings.Contains(out, "disk") {
		t.Errorf("format: %d %s", code, out)
	}
}

// The MCP tool disk_status answers as the API does and rescans on request.
func TestDiskOverMCP(t *testing.T) {
	d := diskDaemon(t, 44*gib, 500*gib)
	d.Start()
	d.waitDisk("the first scan", scanned)
	m := d.StartMCP()
	out, text, bad := m.Tool("disk_status", nil)
	if bad || out["enabled"] != true || len(out["volumes"].([]any)) != 2 || len(out["model_roots"].([]any)) != 2 {
		t.Fatalf("disk_status: %v %s", bad, text)
	}
	if v := out["volumes"].([]any)[0].(map[string]any); v["status"] != "low" || v["free_bytes"] != float64(44*gib) {
		t.Errorf("volume: %v", v)
	}
	hold := filepath.Join(d.dir, "machine", "hold.scan")
	must(t, os.WriteFile(hold, nil, 0o600))
	out, text, bad = m.Tool("disk_status", map[string]any{"rescan": true})
	if bad || out["scan"].(map[string]any)["scanning"] != true {
		t.Fatalf("rescan: %v %s", bad, text)
	}
	if _, text, bad := m.Tool("disk_status", map[string]any{"rescan": true}); !bad || !strings.Contains(text, "already scanning") {
		t.Errorf("second rescan: %v %s", bad, text)
	}
	must(t, os.Remove(hold))
	d.waitDisk("the scan to end", scanned)
}

// A daemon with no disk block watches nothing and says so.
func TestDiskOff(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	code, m := d.API("GET", "/v1/disk", "")
	if code != 200 || m["enabled"] != false || len(m["volumes"].([]any)) != 0 {
		t.Errorf("status: %d %v", code, m)
	}
	if code, _ := d.API("POST", "/v1/disk/scan", ""); code != 409 {
		t.Errorf("rescan: %d", code)
	}
	if out, code := d.CLI("disk"); code != 0 || !strings.Contains(out, "the disk panel is off") {
		t.Errorf("disk: %d %s", code, out)
	}
	if _, q := d.API("GET", "/v1/queue", ""); q["disk"] != nil {
		t.Errorf("queue disk: %v", q["disk"])
	}
}

// A volume that is not mounted (a removable disk): status not_mounted with no numbers, no
// warning, its model root (which names the volume) is not scanned, a step that declares it is
// refused with disk_unavailable, and the next poll after a mount shows it again.
func TestDiskVolumeNotMounted(t *testing.T) {
	d := diskDaemon(t, 500*gib, 500*gib)
	cfg := filepath.Join(d.dir, "config", "nexus", "config.yaml")
	b, err := os.ReadFile(cfg)
	must(t, err)
	must(t, os.WriteFile(cfg, []byte(strings.Replace(string(b), "{name: cold-models, path: /mnt/cold/models}", "{name: cold-models, path: /mnt/cold/models, volume: cold}", 1)), 0o600))
	setCold := func(mounted bool) {
		free := map[string]any{"size_bytes": 2000 * gib, "used_bytes": 1500 * gib, "free_bytes": 500 * gib}
		cold := any(free)
		if !mounted {
			cold = map[string]any{"not_mounted": true}
		}
		b, _ := json.Marshal(map[string]any{"/": free, "/mnt/cold": cold})
		must(t, os.WriteFile(filepath.Join(d.dir, "machine", "disk_free.json"), b, 0o600))
	}
	setCold(false)
	d.Start()
	m := d.waitDisk("the first scan", scanned)
	cold := m["volumes"].([]any)[1].(map[string]any)
	if cold["status"] != "not_mounted" || cold["free_bytes"] != 0.0 || cold["size_bytes"] != 0.0 {
		t.Errorf("cold: %v", cold)
	}
	if r := m["model_roots"].([]any)[1].(map[string]any); r["not_mounted"] != true || r["volume"] != "cold" || r["error"] != nil {
		t.Errorf("the root on cold: %v", r)
	}
	if out, code := d.CLI("disk"); code != 0 || !strings.Contains(out, "not mounted") || !strings.Contains(out, "model root cold-models (/mnt/cold/models): not mounted (volume cold)") {
		t.Errorf("nexus disk: %d\n%s", code, out)
	}
	if _, text := d.scrape(t); !strings.Contains(text, `nexus_disk_mounted{volume="cold"} 0`) || strings.Contains(text, `nexus_disk_free_bytes{volume="cold"}`) {
		t.Errorf("metrics: %v", metricLines(text, "nexus_disk"))
	}
	if code, out := d.API("POST", "/v1/jobs", diskStepJob("no-disk", `{"volume":"cold","expect_gib":1}`)); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	job := d.WaitJob("no-disk", "done", "failed")
	_, full := d.API("GET", "/v1/jobs/no-disk", "")
	run := full["run"].(map[string]any)
	if job["state"] != "failed" || job["error"] != "disk_unavailable" || run["error_detail"] != "cold: not mounted at /mnt/cold" {
		t.Errorf("job: %v detail %v", job, run["error_detail"])
	}
	d.WaitQueue("the baseline back", baselineIdle)
	setCold(true)
	d.waitDisk("cold mounted", func(m map[string]any) bool {
		return m["volumes"].([]any)[1].(map[string]any)["status"] == "ok"
	})
}
