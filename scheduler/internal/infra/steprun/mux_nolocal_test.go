// SPDX-License-Identifier: Apache-2.0
package steprun

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// A Mux with NoLocal refuses every local step whatever local runner sits behind it (the
// runner step_launch child, detached or systemd builds), so a broker-only node never starts
// a host process, and still routes cloud steps to the pool's remote runner.
func TestMuxNoLocalRefusesLocalStepsForEveryStepLaunch(t *testing.T) {
	bases := map[string]domain.StepRunner{
		"child":    Runner{},
		"detached": NewDetached("/nonexistent/nexus", false),
		"systemd":  NewDetached("/nonexistent/nexus", true),
	}
	ctx := context.Background()
	for launch, base := range bases {
		f := newRemoteFixture(t)
		m := &Mux{Base: base, Remote: map[string]*RemoteRunner{testPool: f.r}, NoLocal: true}
		dir := t.TempDir()
		marker := filepath.Join(dir, "ran")
		for _, rt := range []string{"", "podman", "containerd", "kata"} {
			_, err := m.Start(ctx, domain.StepCommand{
				Argv:    []string{"/bin/sh", "-c", "touch " + marker},
				Runtime: rt,
				LogPath: filepath.Join(dir, "log"),
			})
			if !errors.Is(err, rootdomain.ErrLocalWorkloadsDisabled) {
				t.Fatalf("%s: local step (%q) on a node without local workloads: %v", launch, rt, err)
			}
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("%s: a local step ran on a broker-only node", launch)
		}
		p, err := m.Start(ctx, f.command(t, 0))
		if err != nil {
			t.Fatalf("%s: cloud step: %v", launch, err)
		}
		p.Stop(ctx)
		if len(f.rt.Submissions()) != 1 {
			t.Fatalf("%s: cloud submissions = %d", launch, len(f.rt.Submissions()))
		}
	}
}
