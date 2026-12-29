package steprun

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// The supervisor records a kill for memory when the oom_kill count of the memory.events file
// it watches rose while the command ran (here the command itself raises it, standing in for
// the kernel); it records none when the count did not move.
func TestSuperviseRecordsAKillForMemory(t *testing.T) {
	dir := t.TempDir()
	events := filepath.Join(dir, "memory.events")
	for _, c := range []struct {
		name  string
		after string
		want  bool
	}{{"killed", "oom 1\noom_kill 3\n", true}, {"not killed", "oom 0\noom_kill 2\n", false}} {
		if err := os.WriteFile(events, []byte("oom 0\noom_kill 2\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		status := filepath.Join(dir, c.name+".status")
		argv := []string{"python3", "-I", "-c", "import sys; open(sys.argv[1], 'w').write(sys.argv[2]); sys.exit(9)", events, c.after}
		if err := Supervise(status, filepath.Join(dir, c.name+".log"), dir, "", "", 0, events, argv); err != nil {
			t.Fatal(err)
		}
		st, ok := readStatus(status)
		if !ok || st.Exit != 9 || st.OOMKill != c.want {
			t.Errorf("%s: %+v", c.name, st)
		}
		w := &watched{h: domainHandle(status)}
		if w.OOMKilled() != c.want {
			t.Errorf("%s: OOMKilled", c.name)
		}
	}
	if oomKills(filepath.Join(dir, "absent")) != 0 {
		t.Error("an absent file counts kills")
	}
	if !hasMemoryMax([]string{"CPUWeight=idle", "MemoryMax=8G"}) || hasMemoryMax([]string{"MemorySwapMax=0"}) {
		t.Error("hasMemoryMax")
	}
}

func domainHandle(status string) domain.StepHandle { return domain.StepHandle{Status: status} }
