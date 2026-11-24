package e2e

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The GPU clocks over the real binary and the fake machine: with gpu_clocks.driver fake the
// machine's gpu/ directory is a device (device.json: its levels and clocks) that logs every
// apply and restore it gets (calls.log). Generic levels; no real device's table.

type fakeDomain struct {
	Name string `json:"name"`
	MHz  []int  `json:"mhz"`
}

var gpuDomains = []fakeDomain{{"sclk", []int{600, 1500, 2500}}, {"mclk", []int{400, 800, 1000}}, {"fclk", []int{400, 1000, 1600}}, {"socclk", []int{600, 900, 1200}}}

// gpuDaemon is a daemon with the fake GPU driver and a device in "auto".
func gpuDaemon(t *testing.T) *Daemon {
	t.Helper()
	d := NewDaemonDir(t)
	cfg := filepath.Join(d.dir, "config", "nexus", "config.yaml")
	b, err := os.ReadFile(cfg)
	must(t, err)
	must(t, os.WriteFile(cfg, append(b, []byte("gpu_clocks:\n  driver: fake\n  settle_seconds: 0\n")...), 0o600))
	g := filepath.Join(d.dir, "machine", "gpu")
	must(t, os.MkdirAll(g, 0o700))
	clocks := map[string]int{}
	for _, dom := range gpuDomains {
		clocks[dom.Name] = dom.MHz[0]
	}
	dev, _ := json.Marshal(map[string]any{"id": "fake-0", "levels": []string{"auto", "manual", "high", "low"}, "pin_level": "manual", "domains": gpuDomains, "level": "auto", "clocks": clocks})
	must(t, os.WriteFile(filepath.Join(g, "device.json"), dev, 0o600))
	return d
}

// gpuLevel is the level the fake device is at.
func (d *Daemon) gpuLevel() string {
	var dev struct {
		Level string `json:"level"`
	}
	_ = json.Unmarshal([]byte(d.Machine("gpu/device.json")), &dev)
	return dev.Level
}

func (d *Daemon) gpuCalls() []string {
	var out []string
	for _, l := range strings.Split(d.Machine("gpu/calls.log"), "\n") {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

func gpuJob(id string, steps ...string) string {
	return `{"id":"` + id + `","owner":"e2e","server":"baseline","steps":[` + strings.Join(steps, ",") + `]}`
}

func gpuStep(clocks string, spans, sleep string) string {
	return `{"tool":"fake","args":["exp1","--spans","` + spans + `","--sleep","` + sleep + `"],"gpu_clocks":` + clocks + `}`
}

// One job with a pinned step and an auto step: the identical server settings, two arms. The
// queue shows the pin while the step runs, the metrics carry the two series, the helper saw
// the writes in order, and each step has its samples and summary.
func TestGPUPinnedAndAutoStepsInOneJob(t *testing.T) {
	d := gpuDaemon(t)
	d.Start()
	_, q := d.API("GET", "/v1/queue", "")
	if g, _ := q["gpu_clocks"].(map[string]any); g == nil || g["available"] != true || g["level"] != "auto" || g["pinned"] != false || fmt.Sprint(g["domains"]) != "[sclk mclk fclk socclk]" {
		t.Fatalf("idle queue state: %v", q["gpu_clocks"])
	}
	// refused with the levels the device offers
	if code, body := d.API("POST", "/v1/jobs", gpuJob("bad", gpuStep(`{"mclk":900}`, "1", "0"))); code != 422 && code != 400 {
		t.Errorf("an MHz the device lacks: %d %v", code, body)
	} else if !strings.Contains(fmt.Sprint(body), "offered: 400, 800, 1000") {
		t.Errorf("the refusal does not name the levels: %v", body)
	}

	doc := gpuJob("ab", gpuStep(`{"mclk":1000,"fclk":1600}`, "8", "0.25"), gpuStep(`"auto"`, "2", "0.1"))
	if code, out := d.API("POST", "/v1/jobs", doc); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	var pinnedSeen, scraped bool
	for deadline := time.Now().Add(30 * time.Second); !pinnedSeen || !scraped; time.Sleep(50 * time.Millisecond) {
		_, q := d.API("GET", "/v1/queue", "")
		if g, _ := q["gpu_clocks"].(map[string]any); g != nil && g["pinned"] == true && g["sampling"] == true {
			active, _ := g["clocks"].(map[string]any)
			if g["level"] != "manual" || active["mclk"] != 1000.0 || active["fclk"] != 1600.0 || g["requested"] == nil {
				t.Errorf("while pinned: %v", g)
			}
			pinnedSeen = true
			_, text := d.scrape(t)
			for _, want := range []string{"nexus_gpu_clocks_applied 1", `nexus_gpu_clock_mhz{domain="mclk"} 1000`, `nexus_gpu_clock_mhz{domain="fclk"} 1600`} {
				if !strings.Contains(text, want+"\n") {
					t.Errorf("scrape lacks %q:\n%s", want, strings.Join(metricLines(text, "nexus_gpu"), "\n"))
				}
			}
			scraped = true
		}
		if time.Now().After(deadline) {
			t.Fatalf("the queue never showed the pinned step\n%s", d.Log())
		}
	}
	job := d.WaitJob("ab", "done", "failed")
	if job["state"] != "done" {
		t.Fatalf("job: %v %v\n%s", job["state"], job["error"], d.Log())
	}
	steps := job["run"].(map[string]any)["steps"].([]any)
	for i, want := range []struct {
		level string
		mclk  float64
	}{{"manual", 1000}, {"auto", 400}} {
		st := steps[i].(map[string]any)
		rec, _ := st["gpu_clocks"].(map[string]any)
		if rec == nil || rec["samples"].(float64) < 2 {
			t.Fatalf("step %d record: %v", i+1, st["gpu_clocks"])
		}
		if applied := rec["applied"].(map[string]any); applied["level"] != want.level {
			t.Errorf("step %d applied: %v", i+1, applied)
		}
		if sum := rec["summary"].(map[string]any)["clocks"].(map[string]any)["mclk"].(map[string]any); sum["min"] != want.mclk || sum["max"] != want.mclk {
			t.Errorf("step %d mclk summary: %v", i+1, sum)
		}
		f, err := os.Open(filepath.Join(st["out"].(string), "gpu_clocks.jsonl"))
		must(t, err)
		sc, n, prev := bufio.NewScanner(f), 0, -1.0
		for sc.Scan() {
			var line struct {
				T      float64            `json:"t"`
				TS     string             `json:"ts"`
				Level  string             `json:"level"`
				Clocks map[string]float64 `json:"clocks"`
			}
			must(t, json.Unmarshal(sc.Bytes(), &line))
			if line.T < prev || line.TS == "" || line.Level != want.level || line.Clocks["mclk"] != want.mclk {
				t.Errorf("step %d line %d: %s", i+1, n, sc.Text())
			}
			prev = line.T
			n++
		}
		_ = f.Close()
		if n != int(rec["samples"].(float64)) {
			t.Errorf("step %d: %d lines, record says %v", i+1, n, rec["samples"])
		}
	}
	want := []string{"apply manual fclk=1600 mclk=1000", "restore auto", "apply auto", "restore auto"}
	if got := d.gpuCalls(); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("helper calls:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	d.WaitQueue("clocks back", func(q map[string]any) bool {
		g, _ := q["gpu_clocks"].(map[string]any)
		return baselineIdle(q) && g != nil && g["pinned"] == false && g["sampling"] != true
	})
	_, text := d.scrape(t)
	if !strings.Contains(text, "nexus_gpu_clocks_applied 0\n") || len(metricLines(text, "nexus_gpu_clock_mhz")) != 0 {
		t.Errorf("after the job:\n%s", strings.Join(metricLines(text, "nexus_gpu"), "\n"))
	}
	if out, code := d.CLI("status"); code != 0 || !strings.Contains(out, "gpu clocks: auto") {
		t.Errorf("status: %d\n%s", code, out)
	}
	posts, _ := os.ReadFile(filepath.Join(d.dir, "ntfy.jsonl"))
	if !strings.Contains(string(posts), "fclk:1600+mclk:1000") {
		t.Errorf("the step-finished post does not name the clocks:\n%s", posts)
	}
}

// A daemon that stops while a pinned step runs (a new build, say) leaves the clocks as they
// are; the next daemon takes the step over, keeps sampling and puts the baseline back when
// the step ends.
func TestGPUClocksStayAcrossADaemonRestart(t *testing.T) {
	d := gpuDaemon(t)
	d.Start()
	if code, out := d.API("POST", "/v1/jobs", gpuJob("keep", gpuStep(`{"mclk":1000}`, "40", "0.1"))); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		_, job := d.API("GET", "/v1/jobs/keep", "")
		if spans, _ := job["spans"].([]any); len(spans) >= 2 && job["state"] == "running" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the step never ran\n%s", d.Log())
		}
	}
	d.Stop()
	if lvl := d.gpuLevel(); lvl != "manual" {
		t.Errorf("the daemon's stop changed the clocks: level %s", lvl)
	}
	if calls := d.gpuCalls(); len(calls) != 1 {
		t.Errorf("writes while the daemon was away or stopping: %v", calls)
	}
	d.Start()
	job := d.WaitJob("keep", "done", "failed")
	if job["state"] != "done" {
		t.Fatalf("job: %v %v\n%s", job["state"], job["error"], d.Log())
	}
	st := job["run"].(map[string]any)["steps"].([]any)[0].(map[string]any)
	rec := st["gpu_clocks"].(map[string]any)
	if st["attached"] != 1.0 || rec["summary"].(map[string]any)["clocks"].(map[string]any)["mclk"].(map[string]any)["max"] != 1000.0 {
		t.Errorf("attached %v, record %v", st["attached"], rec)
	}
	d.WaitQueue("clocks back", baselineIdle)
	calls := d.gpuCalls()
	if len(calls) != 2 || calls[1] != "restore auto" || d.gpuLevel() != "auto" {
		t.Errorf("helper calls: %v", calls)
	}
}

// With gpu_clocks off (the default) a job that sets it is refused, and the queue state has no
// gpu_clocks object.
func TestGPUClocksOffByDefault(t *testing.T) {
	d := NewDaemonDir(t)
	d.Start()
	code, body := d.API("POST", "/v1/jobs", gpuJob("off", gpuStep(`"auto"`, "1", "0")))
	if code != 422 && code != 400 || !strings.Contains(fmt.Sprint(body), "gpu_clocks.driver is none") {
		t.Errorf("%d %v", code, body)
	}
	if _, q := d.API("GET", "/v1/queue", ""); q["gpu_clocks"] != nil {
		t.Errorf("queue: %v", q["gpu_clocks"])
	}
}

// A machine whose driver does not let sclk and mclk be set (fixed) and refuses their writes: a
// job may not pin them (refused at submit, by name), a job that pins fclk runs, and the restore
// the driver refuses for those two clocks still counts, because the device shows its baseline:
// the queue does not halt.
func TestGPUFixedDomainsAreNotPinnedAndARefusedRestoreDoesNotHalt(t *testing.T) {
	d := gpuDaemon(t)
	for _, name := range []string{"fixed", "refuse"} {
		must(t, os.WriteFile(filepath.Join(d.dir, "machine", "gpu", name), []byte("sclk mclk\n"), 0o600))
	}
	d.Start()
	_, q := d.API("GET", "/v1/queue", "")
	g, _ := q["gpu_clocks"].(map[string]any)
	if g == nil || fmt.Sprint(g["fixed"]) != "[sclk mclk]" {
		t.Fatalf("queue gpu_clocks: %v", g)
	}
	code, body := d.API("POST", "/v1/jobs", gpuJob("fx", gpuStep(`{"mclk":1000,"fclk":1600}`, "1", "0")))
	if code != 422 && code != 400 {
		t.Errorf("a pin of a fixed clock: %d %v", code, body)
	} else if !strings.Contains(fmt.Sprint(body), "mclk: not settable on this machine (settable: fclk, socclk)") {
		t.Errorf("the refusal does not name the fixed clock: %v", body)
	}

	doc := gpuJob("fk", gpuStep(`{"fclk":1600}`, "2", "0.1"), `{"tool":"fake","args":["exp1","--spans","2","--sleep","0.1"]}`)
	if code, out := d.API("POST", "/v1/jobs", doc); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	job := d.WaitJob("fk", "done", "failed")
	if job["state"] != "done" {
		t.Fatalf("job: %v %v\n%s", job["state"], job["error"], d.Log())
	}
	_, q = d.API("GET", "/v1/queue", "")
	if q["halted"] != nil {
		t.Errorf("the queue halted: %v", q["halted"])
	}
	want := "apply manual fclk=1600|restore auto"
	if got := strings.Join(d.gpuCalls(), "|"); got != want {
		t.Errorf("calls %q, want %q", got, want)
	}
	if d.gpuLevel() != "auto" {
		t.Errorf("level %s", d.gpuLevel())
	}
}

// A clock that takes several reads to reach its target (the fake's ramp file: the next N reads
// after a write show the clocks as they were) is waited for: the step runs on the target.
func TestGPUPinnedClocksThatRampAreWaitedFor(t *testing.T) {
	d := gpuDaemon(t)
	must(t, os.WriteFile(filepath.Join(d.dir, "machine", "gpu", "ramp"), []byte("4"), 0o600))
	d.Start()
	if code, out := d.API("POST", "/v1/jobs", gpuJob("rp", gpuStep(`{"mclk":1000}`, "2", "0.1"))); code != 201 {
		t.Fatalf("submit: %d %v", code, out)
	}
	if job := d.WaitJob("rp", "done", "failed"); job["state"] != "done" {
		t.Fatalf("job: %v %v\n%s", job["state"], job["error"], d.Log())
	}
}
