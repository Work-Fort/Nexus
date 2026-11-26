package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// starts counts the starts and stops of the head's engine unit in the fake machine's log.
func engineLines(d *Daemon, unit string) (starts, stops int, lines []string) {
	for _, l := range strings.Split(d.Machine("engine.log"), "\n") {
		switch {
		case strings.HasPrefix(l, "start "+unit):
			starts++
		case strings.HasPrefix(l, "stop "+unit):
			stops++
		default:
			continue
		}
		lines = append(lines, l)
	}
	return
}

// The head's engine connects to its worker only when it starts. A job that yields its server
// (pause --yield) stops the engine whoever manages the baseline (here nobody does, as in the
// rehearsal), and the resume with a new lease starts it again: the engine of the first lease,
// wired to a worker that is gone, is never reused.
func TestTwoMachineYieldStopsTheEngineAndResumeRestartsIt(t *testing.T) {
	p := newWorkerPairShape(t, "127.0.0.1", "", 10, pairShape{headName: "head-box", periphName: "periph-box",
		headUnit: "nexus-llama-rpc", workerUnit: "nexus-rpc-worker", headEnv: []string{"NEXUS_BASELINE__MANAGE=false"}})
	p.submitProgress("tm20", "60", "0.2")
	p.waitWorker("tm20", "granted", func(w map[string]any) bool { return w["state"] == "granted" })
	p.head.WaitJob("tm20", "running")
	if code, body := p.head.API("POST", "/v1/jobs/tm20/pause?server=yield", ""); code != 200 {
		t.Fatalf("pause: %d %v", code, body)
	}
	p.head.WaitJob("tm20", "paused")
	p.periph.WaitJob("tm20.w", "done", "failed", "cancelled")
	if got := strings.TrimSpace(p.head.Machine("engine.active")); got != "" {
		t.Fatalf("the head's engine still runs after the yield: %q\n%s", got, p.head.Log())
	}
	if code, body := p.head.API("POST", "/v1/jobs/tm20/resume", ""); code != 200 {
		t.Fatalf("resume: %d %v", code, body)
	}
	p.waitWorker("tm20", "a new lease", func(w map[string]any) bool { return w["lease"] == "tm20.w2" && w["state"] == "granted" })
	p.head.WaitJob("tm20", "running")
	if starts, stops, lines := engineLines(p.head, "nexus-llama-rpc"); starts != 2 || stops < 1 {
		t.Errorf("the engine's starts and stops: %d starts, %d stops\n%s", starts, stops, strings.Join(lines, "\n"))
	}
	if code, _ := p.head.API("POST", "/v1/jobs/tm20/cancel", ""); code != 200 && code != 202 {
		t.Fatalf("cancel: %d", code)
	}
	p.head.WaitJob("tm20", "cancelled", "failed", "done")
}

// A head daemon that restarts and keeps the same lease keeps its engine: one start only.
func TestTwoMachineHeadRestartKeepsTheEngine(t *testing.T) {
	p := newWorkerPair(t, "127.0.0.1", "", 10)
	p.submit("tm21", "40", "0.5")
	p.waitWorker("tm21", "granted", func(w map[string]any) bool { return w["state"] == "granted" })
	p.head.WaitJob("tm21", "running")
	p.head.Kill()
	p.head.Start()
	if j := p.head.WaitJob("tm21", "done", "failed", "cancelled"); j["state"] != "done" {
		t.Fatalf("head job: %v %v\n%s", j["state"], j["error"], p.head.Log())
	}
	if starts, _, lines := engineLines(p.head, "nexus-llama-rpc"); starts != 1 {
		t.Errorf("a restart with the same lease started the engine %d times\n%s", starts, strings.Join(lines, "\n"))
	}
}

// A head engine that cannot reach its worker logs it and serves alone. With attached_when on its
// worker block the job fails with worker_not_attached and the line, instead of passing without the
// second machine; the lease is released and no step ran.
func TestTwoMachineWorkerNotAttached(t *testing.T) {
	p := newWorkerPairShape(t, "127.0.0.1", "", 10, pairShape{headName: "head-box", periphName: "periph-box",
		headUnit: "nexus-llama-rpc", workerUnit: "nexus-rpc-worker",
		attached: `{log_matches: "RPC[0-9]+", log_not_matches: "Failed to connect", within_s: 2}`})
	if err := os.WriteFile(filepath.Join(p.head.dir, "machine", "engine_log"), []byte("Failed to connect to 127.0.0.1:50052\nlistening\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.submit("tm22", "4", "0.2")
	j := p.head.WaitJob("tm22", "done", "failed", "cancelled")
	if j["state"] != "failed" || j["error"] != "worker_not_attached" {
		t.Fatalf("head job: %v %v\n%s", j["state"], j["error"], p.head.Log())
	}
	if d, _ := runOf(j)["error_detail"].(string); !strings.Contains(d, "Failed to connect to 127.0.0.1:50052") {
		t.Errorf("error_detail: %q", d)
	}
	p.periph.WaitJob("tm22.w", "done", "failed", "cancelled")
	p.assertPeripheralBack(t)
}

// The same engine log with the line of a worker that was added: the job passes.
func TestTwoMachineWorkerAttached(t *testing.T) {
	p := newWorkerPairShape(t, "127.0.0.1", "", 10, pairShape{headName: "head-box", periphName: "periph-box",
		headUnit: "nexus-llama-rpc", workerUnit: "nexus-rpc-worker",
		attached: `{log_matches: "RPC[0-9]+", log_not_matches: "Failed to connect", within_s: 2}`})
	if err := os.WriteFile(filepath.Join(p.head.dir, "machine", "engine_log"), []byte("using device RPC0\nlistening\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.submit("tm23", "4", "0.2")
	if j := p.head.WaitJob("tm23", "done", "failed", "cancelled"); j["state"] != "done" {
		t.Fatalf("head job: %v %v\n%s", j["state"], j["error"], p.head.Log())
	}
}
