// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/isolatedproto"
	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

// Durable, generation-bound state of a child netns C, kept under NetNSStateRoot
// (outside ScratchRoot, so orphan cleanup never removes it).
const (
	// NetNSAllocated is written before NetNS.Create: C may exist.
	NetNSAllocated = "allocated"
	// NetNSVerifiedClosed is written after a vsock dump of C (through the retained
	// handle, or the bind mount before it is unmounted) observed zero sockets, before
	// the handle is closed and C unmounted.
	NetNSVerifiedClosed = "verified_closed"
)

type netnsRecord struct {
	Generation             string `json:"generation"`
	NSPath                 string `json:"ns_path"`
	State                  string `json:"state"`
	ObservedVsockListeners int    `json:"observed_vsock_listeners"`
}

func (l *Launcher) netnsStatePath(gen string) string {
	return filepath.Join(l.cfg.NetNSStateRoot, gen+".json")
}

// writeNetNSState atomically and durably records the state of gen's child netns.
func (l *Launcher) writeNetNSState(rec netnsRecord) error {
	if !isolatedproto.ValidSandboxGeneration(rec.Generation) {
		return fmt.Errorf("isolated kata: invalid sandbox generation %q", rec.Generation)
	}
	l.stateMu.Lock()
	defer l.stateMu.Unlock()
	if err := os.MkdirAll(l.cfg.NetNSStateRoot, 0o700); err != nil {
		return fmt.Errorf("isolated kata: netns state root: %w", err)
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(l.cfg.NetNSStateRoot, ".tmp-*")
	if err != nil {
		return fmt.Errorf("isolated kata: netns state: %w", err)
	}
	tmp := f.Name()
	_, werr := f.Write(b)
	err = errors.Join(werr, f.Sync(), f.Close())
	if err == nil {
		err = os.Rename(tmp, l.netnsStatePath(rec.Generation))
	}
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("isolated kata: netns state: %w", err)
	}
	return syncDir(l.cfg.NetNSStateRoot)
}

// readNetNSState returns gen's record, or found=false when none was ever written. A
// malformed record, or one bound to another generation or path, is an error.
func (l *Launcher) readNetNSState(gen, nsPath string) (rec netnsRecord, found bool, err error) {
	b, err := os.ReadFile(l.netnsStatePath(gen))
	if errors.Is(err, fs.ErrNotExist) {
		return rec, false, nil
	}
	if err != nil {
		return rec, false, fmt.Errorf("isolated kata: netns state: %w", err)
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		return rec, false, fmt.Errorf("isolated kata: netns state: %w", err)
	}
	if rec.Generation != gen || rec.NSPath != nsPath ||
		(rec.State != NetNSAllocated && rec.State != NetNSVerifiedClosed) {
		return rec, false, fmt.Errorf("isolated kata: netns state of %s does not match generation %s at %s", rec.Generation, gen, nsPath)
	}
	return rec, true, nil
}

// listenerVerdict is the result of the last listener observation Teardown made for a
// generation; Listeners reports from it.
type listenerVerdict struct {
	open int
	err  error
}

func (l *Launcher) setVerdict(gen string, v listenerVerdict) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.verdicts[gen] = v
}

// observeListeners runs inside Teardown after the task is killed and deleted, and
// before the retained handle is closed and C unmounted. It records whether zero
// listening vsock sockets were actually observed in C (or, after a restart, that C
// provably never existed or was verified closed before it was removed).
// containerSeen reports whether any container, task or process of gen was found.
func (l *Launcher) observeListeners(gen, nsPath string, ns ChildNS, containerSeen bool) listenerVerdict {
	count := func(socks []vsockproof.VsockSocket, err error) listenerVerdict {
		if err != nil {
			return listenerVerdict{err: fmt.Errorf("isolated kata: vsock dump of child netns: %w", err)}
		}
		if n := len(socks); n > 0 {
			return listenerVerdict{open: n, err: fmt.Errorf("isolated kata: %d vsock sockets still open in child netns", n)}
		}
		if err := l.writeNetNSState(netnsRecord{Generation: gen, NSPath: nsPath, State: NetNSVerifiedClosed}); err != nil {
			return listenerVerdict{err: err}
		}
		return listenerVerdict{}
	}
	if ns != nil {
		return count(settledDump(ns.DumpVsock))
	}
	if _, err := os.Lstat(nsPath); err == nil {
		return count(settledDump(func() ([]vsockproof.VsockSocket, error) { return l.cfg.NetNS.DumpVsockAt(nsPath) }))
	} else if !errors.Is(err, fs.ErrNotExist) {
		return listenerVerdict{err: fmt.Errorf("isolated kata: netns path: %w", err)}
	}
	// C is already gone and nothing was observed now: only durable state can prove it.
	rec, found, err := l.readNetNSState(gen, nsPath)
	switch {
	case err != nil:
		return listenerVerdict{err: err}
	case found && rec.State == NetNSVerifiedClosed && rec.ObservedVsockListeners == 0:
		return listenerVerdict{}
	case found:
		return listenerVerdict{err: errors.New("isolated kata: child netns vanished without a verified closure, listeners unverifiable")}
	case containerSeen:
		return listenerVerdict{err: errors.New("isolated kata: sandbox existed but its child netns has no state, listeners unverifiable")}
	}
	// No allocation record (written before Create), no path and no sandbox: C was never created.
	return listenerVerdict{}
}

const (
	dumpAttempts = 5
	dumpPause    = 20 * time.Millisecond
)

// settledDump dumps again, a few times, while sockets remain: a process that this daemon is
// starting at that moment holds a copy of a closed listener until it execs. Only a dump that
// shows no socket counts as closed.
func settledDump(dump func() ([]vsockproof.VsockSocket, error)) (socks []vsockproof.VsockSocket, err error) {
	for i := range dumpAttempts {
		if i > 0 {
			time.Sleep(dumpPause)
		}
		if socks, err = dump(); err != nil || len(socks) == 0 {
			break
		}
	}
	return socks, err
}

// CleanNetNSState scans NetNSStateRoot: it removes every interrupted .tmp-* entry,
// every entry that is not a <gen>.json record, and every record whose generation
// keep rejects and no live sandbox of this process owns. Records keep accepts (a
// running row, or one whose cleanup failed) are kept untouched, so a verified_closed
// record survives while a committed success awaits sink recovery.
func (o Ops) CleanNetNSState(_ context.Context, keep func(gen string) bool) error {
	l := o.L
	if keep == nil {
		return errors.New("isolated kata: netns state cleanup needs a keep set")
	}
	l.mu.Lock()
	live := map[string]bool{}
	for g := range l.sbx {
		live[g] = true
	}
	l.mu.Unlock()
	l.stateMu.Lock()
	defer l.stateMu.Unlock()
	ents, err := os.ReadDir(l.cfg.NetNSStateRoot)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("isolated kata: netns state root: %w", err)
	}
	var errs []error
	changed := false
	for _, e := range ents {
		gen, isRec := strings.CutSuffix(e.Name(), ".json")
		if isRec && e.Type().IsRegular() && isolatedproto.ValidSandboxGeneration(gen) && (live[gen] || keep(gen)) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(l.cfg.NetNSStateRoot, e.Name())); err != nil {
			errs = append(errs, fmt.Errorf("isolated kata: remove netns state %s: %w", e.Name(), err))
			continue
		}
		changed = true
	}
	if changed {
		errs = append(errs, syncDir(l.cfg.NetNSStateRoot))
	}
	return errors.Join(errs...)
}
