// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	apievents "github.com/containerd/containerd/api/events"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestExitWatcher(t *testing.T) {
	oom := &apievents.TaskOOM{ContainerID: "c"}
	exit := func(code uint32) any { return &apievents.TaskExit{ContainerID: "c", ID: "c", ExitStatus: code} }
	for _, tc := range []struct {
		name   string
		events []any
		info   exitInfo
		want   domain.ExitEvent
	}{
		{"plain exit", []any{exit(3)}, exitInfo{oomKill: true}, domain.ExitEvent{ExitCode: 3}},
		{"oom event", []any{oom, exit(255)}, exitInfo{}, domain.ExitEvent{ExitCode: 255, OOMKilled: true, Detail: "containerd task OOM event"}},
		{"oom event and sigkill", []any{oom, exit(137)}, exitInfo{}, domain.ExitEvent{ExitCode: 137, OOMKilled: true, Detail: "containerd task OOM event"}},
		{"cgroup", []any{exit(137)}, exitInfo{oomKill: true}, domain.ExitEvent{ExitCode: 137, OOMKilled: true, Detail: "host cgroup oom_kill"}},
		{"cgroup beats lost shim", []any{exit(255)}, exitInfo{oomKill: true, lost: "gone"}, domain.ExitEvent{ExitCode: 255, OOMKilled: true, RuntimeLost: true, Detail: "host cgroup oom_kill"}},
		{"lost shim", []any{exit(255)}, exitInfo{lost: "gone"}, domain.ExitEvent{ExitCode: 255, RuntimeLost: true, Detail: "gone"}},
		{"process exited 255", []any{exit(255)}, exitInfo{}, domain.ExitEvent{ExitCode: 255}},
		{"oom of an earlier task", []any{oom, &apievents.TaskStart{ContainerID: "c"}, exit(137)}, exitInfo{}, domain.ExitEvent{ExitCode: 137}},
		{"oom of a deleted task", []any{oom, &apievents.TaskDelete{ContainerID: "c"}, exit(137)}, exitInfo{}, domain.ExitEvent{ExitCode: 137}},
		{"exec events", []any{oom, &apievents.TaskDelete{ContainerID: "c", ID: "e"}, &apievents.TaskExit{ContainerID: "c", ID: "e", ExitStatus: 1}, exit(137)},
			exitInfo{}, domain.ExitEvent{ExitCode: 137, OOMKilled: true, Detail: "containerd task OOM event"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := make(chan domain.ExitEvent, 4)
			w := &exitWatcher{
				inspect: func(context.Context, string) exitInfo { return tc.info },
				onExit:  func(ev domain.ExitEvent) { got <- ev },
				oom:     map[string]struct{}{},
			}
			for _, ev := range tc.events {
				w.handle(context.Background(), ev)
			}
			w.wg.Wait()
			tc.want.ContainerID = "c"
			if len(got) != 1 {
				t.Fatalf("%d exits reported, want 1", len(got))
			}
			if ev := <-got; ev != tc.want {
				t.Errorf("got %+v, want %+v", ev, tc.want)
			}
			if len(w.oom) != 0 {
				t.Errorf("oom events left over: %v", w.oom)
			}
		})
	}
}

// An exit being looked into holds up no other, and an OOM event that arrives
// meanwhile still counts.
func TestExitWatcher_SlowInspect(t *testing.T) {
	got := make(chan domain.ExitEvent, 4)
	release := make(chan struct{})
	w := &exitWatcher{
		inspect: func(context.Context, string) exitInfo { <-release; return exitInfo{} },
		onExit:  func(ev domain.ExitEvent) { got <- ev },
		oom:     map[string]struct{}{},
	}
	ctx := context.Background()
	w.handle(ctx, &apievents.TaskExit{ContainerID: "slow", ID: "slow", ExitStatus: 137})
	w.handle(ctx, &apievents.TaskExit{ContainerID: "fast", ID: "fast", ExitStatus: 1})
	select {
	case ev := <-got:
		if ev.ContainerID != "fast" {
			t.Fatalf("first exit = %+v", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("exit held up")
	}
	w.handle(ctx, &apievents.TaskOOM{ContainerID: "slow"})
	close(release)
	w.wg.Wait()
	if ev := <-got; ev.ContainerID != "slow" || !ev.OOMKilled {
		t.Fatalf("slow exit = %+v", ev)
	}
}

func TestCgroupOOMKilled(t *testing.T) {
	root := t.TempDir()
	write := func(cgroup, events string) {
		dir := filepath.Join(root, cgroup)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "memory.events"), []byte(events), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("", "oom_kill 9\n")
	write("ns/clean", "low 0\nhigh 0\nmax 4\noom 1\noom_kill 0\noom_group_kill 0\n")
	write("ns/killed", "low 0\nhigh 0\nmax 4\noom 1\noom_kill 1\noom_group_kill 0\n")
	write("ns/kata_vm", "oom_kill 2\n")
	write("kata_overhead/vm2", "oom_kill 1\n")
	for _, tc := range []struct {
		path, id string
		want     bool
	}{
		{"/ns/clean", "clean", false},
		{"/ns/killed", "killed", true},
		{"/ns/vm", "vm", true},
		{"/ns/vm2", "vm2", true},
		{"/ns/missing", "missing", false},
		{"/", "x", false},
		{"", "x", false},
		{"system.slice:nexus:x", "x", false},
	} {
		if got := cgroupOOMKilled(root, tc.path, tc.id); got != tc.want {
			t.Errorf("cgroupOOMKilled(%q) = %v", tc.path, got)
		}
	}
}
