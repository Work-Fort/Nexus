// SPDX-License-Identifier: Apache-2.0
package steprun

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// fakeRm replaces podmanRm for one test and returns the names it was asked to remove.
func fakeRm(t *testing.T) func() []string {
	var mu sync.Mutex
	var names []string
	old := podmanRm
	podmanRm = func(_ context.Context, name string) error {
		mu.Lock()
		defer mu.Unlock()
		names = append(names, name)
		return nil
	}
	t.Cleanup(func() { podmanRm = old })
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), names...)
	}
}

// A child step's container is removed when the step is stopped (cancel, timeout, pause).
func TestRunnerStopRemovesTheContainer(t *testing.T) {
	removed := fakeRm(t)
	dir := t.TempDir()
	p, err := Runner{}.Start(context.Background(), domain.StepCommand{
		Argv: []string{"sleep", "30"}, LogPath: filepath.Join(dir, "log"), ContainerName: "nexus-step-j1-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	p.Stop(context.Background())
	if got := removed(); len(got) != 1 || got[0] != "nexus-step-j1-1" {
		t.Errorf("removed %v, want [nexus-step-j1-1]", got)
	}

	// a step without a container removes nothing
	p, err = Runner{}.Start(context.Background(), domain.StepCommand{Argv: []string{"sleep", "30"}, LogPath: filepath.Join(dir, "log")})
	if err != nil {
		t.Fatal(err)
	}
	p.Stop(context.Background())
	if got := removed(); len(got) != 1 {
		t.Errorf("removed %v for a step without a container", got)
	}
}

// RemoveContainer never hands podman a name that reads as an option.
func TestRemoveContainerRefusesOptionNames(t *testing.T) {
	removed := fakeRm(t)
	RemoveContainer(context.Background(), "")
	RemoveContainer(context.Background(), "--all")
	Runner{}.RemoveContainer(context.Background(), "nexus-step-a-1")
	(&Detached{}).RemoveContainer(context.Background(), "nexus-step-b-1")
	if got := strings.Join(removed(), " "); got != "nexus-step-a-1 nexus-step-b-1" {
		t.Errorf("removed %q", got)
	}
}

// A systemd step with a container: its unit removes the container whenever it ends
// (ExecStopPost), and a stop of the step removes it too. systemd-run and systemctl are
// stand-ins that log their arguments.
func TestDetachedSystemdRemovesTheContainer(t *testing.T) {
	removed := fakeRm(t)
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	runLog := filepath.Join(dir, "systemd-run.log")
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("systemd-run", "for a in \"$@\"; do echo \"$a\" >> "+runLog+"; done\n")
	write("systemctl", "case \"$2\" in is-active) echo inactive;; show) echo 0;; esac\n")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	d := &Detached{Exe: "/bin/true", Systemd: true, Poll: 10 * time.Millisecond, Alive: 10 * time.Millisecond}
	p, err := d.Start(context.Background(), domain.StepCommand{
		Argv: []string{"podman", "run", "img"}, Name: "nexus-step-j2-1-r0", StatusPath: filepath.Join(dir, "s.status.json"),
		LogPath: filepath.Join(dir, "log"), Properties: []string{"MemoryMax=2G"}, ContainerName: "nexus-step-j2-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(runLog)
	if !strings.Contains(string(b), "--property=ExecStopPost=/usr/bin/env podman rm -f --ignore --time 0 nexus-step-j2-1\n") {
		t.Errorf("systemd-run arguments lack the ExecStopPost cleanup:\n%s", b)
	}
	p.Stop(context.Background())
	if got := removed(); len(got) != 1 || got[0] != "nexus-step-j2-1" {
		t.Errorf("removed %v, want [nexus-step-j2-1]", got)
	}
}
