// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

// listenerEnv is a restart env whose verifier uses the real Listeners observer.
func listenerEnv(t *testing.T, shim bool) *restartEnv {
	t.Helper()
	e := newRestart(t, shim)
	e.rv.Listeners = Listeners{L: e.ops.L}
	return e
}

func readState(t *testing.T, l *Launcher, gen string) netnsRecord {
	t.Helper()
	b, err := os.ReadFile(l.netnsStatePath(gen))
	if err != nil {
		t.Fatal(err)
	}
	var r netnsRecord
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestListenersLiveHandleObservedBeforeClose(t *testing.T) {
	for _, open := range []bool{false, true} {
		e := listenerEnv(t, false)
		l := e.ops.L
		nsPath, _ := e.ns.Path("g-1")
		child := &fakeChild{path: nsPath}
		if open {
			child.socks = []vsockproof.VsockSocket{{}}
		}
		l.sbx["g-1"] = &Sandbox{l: l, gen: "g-1", ns: child, scratch: l.scratch("g-1")}
		ok, err := e.ops.Teardown(context.Background(), "job-1", "g-1")
		if !child.dumped || !child.closed {
			t.Fatalf("dumped %v closed %v", child.dumped, child.closed)
		}
		if open {
			if ok || err == nil {
				t.Fatal("open vsock socket on retained handle reported clean")
			}
			continue
		}
		if !ok || err != nil {
			t.Fatal(ok, err)
		}
		if r := readState(t, l, "g-1"); r.State != NetNSVerifiedClosed || r.ObservedVsockListeners != 0 {
			t.Fatalf("%+v", r)
		}
		if len(e.ns.atDumps) != 0 {
			t.Fatal("dumped by path despite a retained handle")
		}
	}
}

func TestListenersRestartDumpsBeforeUnmount(t *testing.T) {
	for _, open := range []bool{false, true} {
		e := listenerEnv(t, true)
		if open {
			e.ns.atSocks = []vsockproof.VsockSocket{{}}
		}
		ok, err := e.ops.Teardown(context.Background(), "job-1", "g-1")
		nsPath, _ := e.ns.Path("g-1")
		// A dump that shows a socket is repeated a few times; closure needs one that shows none.
		want := 1
		if open {
			want = dumpAttempts
		}
		if len(e.ns.atDumps) != want || slices.ContainsFunc(e.ns.atDumps, func(p string) bool { return p != nsPath }) {
			t.Fatalf("dumps %v", e.ns.atDumps)
		}
		if open != (!ok || err != nil) {
			t.Fatalf("open=%v ok=%v err=%v", open, ok, err)
		}
	}
}

func TestListenersAlreadyUnlinkedFailsClosed(t *testing.T) {
	ctx := context.Background()
	// allocated, then C vanished without an observation
	e := listenerEnv(t, false)
	nsPath, _ := e.ns.Path("g-1")
	if err := e.ops.L.writeNetNSState(netnsRecord{Generation: "g-1", NSPath: nsPath, State: NetNSAllocated}); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(nsPath)
	if ok, err := e.ops.Teardown(ctx, "job-1", "g-1"); ok || err == nil {
		t.Fatal("unexplained missing netns reported clean")
	}
	// no state but a sandbox existed (shim found): C must have existed
	e = listenerEnv(t, true)
	nsPath, _ = e.ns.Path("g-1")
	_ = os.Remove(nsPath)
	if ok, err := e.ops.Teardown(ctx, "job-1", "g-1"); ok || err == nil {
		t.Fatal("missing netns of an existing sandbox reported clean")
	}
	// no state but the container is still listed
	e = listenerEnv(t, false)
	nsPath, _ = e.ns.Path("g-1")
	_ = os.Remove(nsPath)
	e.rt.isolated = []IsolatedContainer{{ID: ContainerID("g-1"), Labels: map[string]string{LabelGeneration: "g-1"}}}
	if ok, err := e.ops.Teardown(ctx, "job-1", "g-1"); ok || err == nil {
		t.Fatal("missing netns of a listed container reported clean")
	}
}

func TestListenersNeverCreatedAndVerifiedClosed(t *testing.T) {
	ctx := context.Background()
	// crash before NetNS.Create: no record, no path, no sandbox
	e := listenerEnv(t, false)
	nsPath, _ := e.ns.Path("g-1")
	_ = os.Remove(nsPath)
	if ok, err := e.ops.Teardown(ctx, "job-1", "g-1"); !ok || err != nil {
		t.Fatal("never-created netns", ok, err)
	}
	// verified closed earlier, C removed, then a restart tears down again
	e = listenerEnv(t, true)
	if ok, err := e.ops.Teardown(ctx, "job-1", "g-1"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	fresh, err := New(e.ops.L.cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.ops.L = fresh
	e.rv.Listeners = Listeners{L: fresh}
	if ok, err := e.ops.Teardown(ctx, "job-1", "g-1"); !ok || err != nil {
		t.Fatal("verified_closed not honoured after restart", ok, err)
	}
}

// A row that progressed past namespace creation never counts a vanished netns
// without a verified_closed record as never created.
func TestTeardownStartedFailsClosedWithoutRecord(t *testing.T) {
	e := listenerEnv(t, false)
	nsPath, _ := e.ns.Path("g-1")
	_ = os.Remove(nsPath)
	if ok, err := e.ops.TeardownStarted(context.Background(), "job-1", "g-1"); ok || err == nil {
		t.Fatal("released row with vanished netns and no record reported clean")
	}
}

// A teardown that fails after closing the retained handle is retried in the same
// process: the retry must not dump the closed handle, and proves closure from the
// verified_closed record written before the close.
func TestTeardownRetryAfterHandleClose(t *testing.T) {
	ctx := context.Background()
	e := listenerEnv(t, false)
	l := e.ops.L
	nsPath, _ := e.ns.Path("g-1")
	child := &fakeChild{path: nsPath}
	l.sbx["g-1"] = &Sandbox{l: l, gen: "g-1", ns: child, scratch: l.scratch("g-1")}
	e.rv.CD = fakeCD{container: true} // transient: the container is still listed
	if ok, err := e.ops.Teardown(ctx, "job-1", "g-1"); ok || err == nil {
		t.Fatal("first teardown should fail")
	}
	if !child.closed || l.sbx["g-1"] == nil || l.sbx["g-1"].ns != nil {
		t.Fatalf("closed %v, handle still retained after close", child.closed)
	}
	e.rv.CD = fakeCD{}
	if ok, err := e.ops.Teardown(ctx, "job-1", "g-1"); !ok || err != nil {
		t.Fatal("retry after handle close:", ok, err)
	}
}

func TestCleanNetNSState(t *testing.T) {
	e := newRestart(t, false)
	l := e.ops.L
	root := l.cfg.NetNSStateRoot
	for _, g := range []string{"g-keep", "g-done", "g-live"} {
		p, _ := e.ns.Path(g)
		if err := l.writeNetNSState(netnsRecord{Generation: g, NSPath: p, State: NetNSVerifiedClosed}); err != nil {
			t.Fatal(err)
		}
	}
	for _, junk := range []string{".tmp-123", "junk.txt", "BAD GEN.json"} {
		if err := os.WriteFile(filepath.Join(root, junk), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(root, ".tmp-dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	l.sbx["g-live"] = &Sandbox{l: l, gen: "g-live"}
	if err := e.ops.CleanNetNSState(context.Background(), func(g string) bool { return g == "g-keep" }); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(root)
	var got []string
	for _, x := range ents {
		got = append(got, x.Name())
	}
	if strings.Join(got, ",") != "g-keep.json,g-live.json" {
		t.Fatalf("left %v", got)
	}
	if err := e.ops.CleanNetNSState(context.Background(), nil); err == nil {
		t.Fatal("nil keep set accepted")
	}
}
