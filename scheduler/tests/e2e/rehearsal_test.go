package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The rehearsal on one machine (examples/rehearsal): a head and a "peripheral" are two daemons
// on one host, with their own ports, state directories, machine names and units, the worker
// published on 127.0.0.1, and one container store that both see (podman's). Neither daemon may
// take the other's container for a stray: the head starting its engine sweeps the strays of
// its own, and must leave the worker's container alone.
func TestRehearsalTwoDaemonsOneHost(t *testing.T) {
	p := newWorkerPairShape(t, "127.0.0.1", "", 10, pairShape{
		headName: "rehearsal-head", periphName: "rehearsal-periph",
		headUnit: "nexus-rehearsal-head-engine", workerUnit: "nexus-rehearsal-periph-worker", shareContainers: true})
	p.submit("rh1", "8", "0.4")
	// both containers exist at once, the worker's and the head's engine's, while the job runs
	seen := false
	var j map[string]any
	for deadline := time.Now().Add(40 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		files, _ := filepath.Glob(filepath.Join(p.head.dir, "machine", "containers", "*.json"))
		names := strings.Join(files, " ")
		seen = seen || strings.Contains(names, "engine-rh1.json") && strings.Contains(names, "engine-rh1.w.json")
		if _, j = p.head.API("GET", "/v1/jobs/rh1", ""); j["state"] == "done" || j["state"] == "failed" || j["state"] == "cancelled" {
			break
		}
	}
	if j["state"] != "done" {
		t.Fatalf("head job: %v %v\nhead:\n%s\nperiph:\n%s", j["state"], j["error"], p.head.Log(), p.periph.Log())
	}
	if !seen {
		t.Error("the two containers never existed together")
	}
	p.periph.WaitJob("rh1.w", "done", "failed", "cancelled")
	p.assertPeripheralBack(t)
	for name, d := range map[string]*Daemon{"head": p.head, "peripheral": p.periph} {
		if _, q := d.API("GET", "/v1/queue", ""); q["engine_sweeps"] != nil {
			t.Errorf("the %s swept a container: %v", name, q["engine_sweeps"])
		}
	}
	// no daemon stopped or removed a container that was not its own
	for _, line := range strings.Split(p.head.Machine("engine.log"), "\n") {
		if strings.HasPrefix(line, "container-") && strings.Contains(line, "rh1-w") {
			t.Errorf("the head touched the worker's container: %s", line)
		}
	}
	if !strings.Contains(p.head.Machine("engine.log"), "start nexus-rehearsal-head-engine") || !strings.Contains(p.periph.Machine("engine.log"), "start nexus-rehearsal-periph-worker") {
		t.Errorf("the units: head %q periph %q", p.head.Machine("engine.log"), p.periph.Machine("engine.log"))
	}
}

// The example configurations of the rehearsal pass "config check" as they are, and say nothing
// of the worker published on 127.0.0.1.
func TestRehearsalExampleConfigsCheck(t *testing.T) {
	for _, name := range []string{"head.yaml", "peripheral.yaml"} {
		cmd := exec.Command(bin, "--config", filepath.Join("..", "..", "examples", "rehearsal", name), "config", "check")
		x := t.TempDir()
		cmd.Env = append(os.Environ(), "XDG_CONFIG_HOME="+x, "XDG_DATA_HOME="+x)
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "ok:") || strings.Contains(string(out), "warning") {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
}
