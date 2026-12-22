package machine

import (
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// stop_timeout_s bounds the time to a hard kill: the unit's stop timeout is that many seconds and the
// container's removal afterwards does not wait again.
func TestEngineStartScriptStopTimeIsNotDoubled(t *testing.T) {
	run := domain.EngineRun{Unit: "eng.service", Argv: []string{"podman", "run", "x"}, Container: "nexus-engine-j1", StopTimeoutS: 10}
	script := engineStartScript(run)
	if !strings.Contains(script, "'TimeoutStopSec=10'") && !strings.Contains(script, "TimeoutStopSec=10 ") && !strings.Contains(script, "TimeoutStopSec=10\"") {
		t.Errorf("the unit's stop timeout should be stop_timeout_s (10): %s", script)
	}
	if !strings.Contains(script, "podman rm -f --ignore --time 0 nexus-engine-j1") {
		t.Errorf("the stop-post removal should not wait a second time: %s", script)
	}
	if strings.Contains(script, "--time 10") || strings.Contains(script, "TimeoutStopSec=20") {
		t.Errorf("the stop time is counted twice: %s", script)
	}
	if got := engineStartScript(domain.EngineRun{Unit: "eng.service", Argv: []string{"x"}}); !strings.Contains(got, "TimeoutStopSec=120") {
		t.Errorf("a unit without a container keeps its 120 s: %s", got)
	}
	overridden := engineStartScript(domain.EngineRun{
		Unit:       "eng.service",
		Argv:       []string{"x"},
		Properties: []string{"MemorySwapMax=4G", "MemoryMax=64G"},
	})
	for _, want := range []string{"MemorySwapMax=4G", "OOMScoreAdjust=500", "ManagedOOMMemoryPressure=kill", "MemoryMax=64G"} {
		if !strings.Contains(overridden, want) {
			t.Errorf("override script missing %q: %s", want, overridden)
		}
	}
	if strings.Contains(overridden, "MemorySwapMax=0") {
		t.Errorf("default MemorySwapMax=0 should be overridden: %s", overridden)
	}
}

func TestEngineStartScriptPinsEngineSlice(t *testing.T) {
	got := engineStartScript(domain.EngineRun{Unit: "eng.service", Argv: []string{"x"}, Properties: []string{"Slice=other.slice", "CPUWeight=50"}})
	if !strings.Contains(got, "--slice='nexus.slice'") {
		t.Errorf("engine not started in the engine slice: %s", got)
	}
	if strings.Contains(got, "other.slice") {
		t.Errorf("Slice property override was honoured: %s", got)
	}
	if !strings.Contains(got, "CPUWeight=50") {
		t.Errorf("other properties dropped: %s", got)
	}
}
