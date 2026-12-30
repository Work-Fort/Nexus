// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/Work-Fort/Nexus/internal/infra/isolatedproto"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedteardown"
	"github.com/Work-Fort/Nexus/internal/infra/procident"
)

// ArchiveOutput writes a deterministic tar of dir (sorted names, zeroed times and
// owners, regular files and directories only) to dst and returns its SHA-256.
func ArchiveOutput(dir, dst string) (string, error) {
	var paths []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == dir {
			return nil
		}
		if !d.Type().IsRegular() && !d.IsDir() {
			return fmt.Errorf("isolated kata: output %s is not a regular file or directory", p)
		}
		paths = append(paths, p)
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Strings(paths)
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	tw := tar.NewWriter(io.MultiWriter(f, h))
	for _, p := range paths {
		rel, _ := filepath.Rel(dir, p)
		fi, err := os.Lstat(p)
		if err != nil {
			return "", err
		}
		hdr := &tar.Header{Name: filepath.ToSlash(rel), Mode: 0o644, Format: tar.FormatPAX}
		if fi.IsDir() {
			hdr.Typeflag, hdr.Name, hdr.Mode = tar.TypeDir, hdr.Name+"/", 0o755
		} else {
			hdr.Typeflag, hdr.Size = tar.TypeReg, fi.Size()
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return "", err
		}
		if fi.Mode().IsRegular() {
			src, err := os.Open(p)
			if err != nil {
				return "", err
			}
			_, err = io.Copy(tw, src)
			src.Close()
			if err != nil {
				return "", err
			}
		}
	}
	if err := tw.Close(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), f.Sync()
}

// discoverProcs reads the shim pid of container id and returns the shim and every
// live descendant with its start time. A missing shim.pid means no task was ever
// started (or it already exited); the verifier's marker scan covers that case.
func (l *Launcher) discoverProcs(id string) ([]isolatedteardown.ProcRef, error) {
	root := l.cfg.ProcRoot
	shims, err := l.shimPIDs(id)
	if err != nil {
		return nil, err
	}
	var out []isolatedteardown.ProcRef
	isShim := map[int]bool{}
	for _, shim := range shims {
		st, err := l.cfg.StartTime(root, shim)
		if errors.Is(err, fs.ErrNotExist) {
			continue // shim gone; the marker scan still checks for leftovers
		}
		if err != nil {
			return nil, fmt.Errorf("isolated kata: shim %d: %w", shim, err)
		}
		isShim[shim] = true
		out = append(out, isolatedteardown.ProcRef{PID: shim, StartTime: st})
	}
	if len(out) == 0 {
		return nil, nil
	}
	ents, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	parent := map[int]int{}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		sb, err := os.ReadFile(filepath.Join(root, e.Name(), "stat"))
		if err != nil {
			continue // exited during the scan
		}
		if pp, err := parsePPID(string(sb)); err == nil {
			parent[pid] = pp
		}
	}
	for pid := range parent {
		if isShim[pid] {
			continue
		}
		seen := map[int]bool{}
		for p := parent[pid]; p > 1 && !seen[p]; p = parent[p] {
			seen[p] = true
			if isShim[p] {
				if t, err := l.cfg.StartTime(root, pid); err == nil {
					out = append(out, isolatedteardown.ProcRef{PID: pid, StartTime: t})
				}
				break
			}
		}
	}
	return out, nil
}

// shimPIDs reads the shim's pid from containerd's shim.pid. That file is root's: a daemon that
// may not read it finds the shims of id by their command lines, which everyone may read.
func (l *Launcher) shimPIDs(id string) ([]int, error) {
	b, err := os.ReadFile(l.cfg.Runtime.ShimPIDFile(id))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case errors.Is(err, fs.ErrPermission):
		pids, err := procident.FindShims(l.cfg.ProcRoot, l.cfg.Runtime.Namespace(), id)
		if err != nil {
			return nil, fmt.Errorf("isolated kata: %w", err)
		}
		return pids, nil
	case err != nil:
		return nil, fmt.Errorf("isolated kata: shim pid: %w", err)
	}
	shim, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || shim <= 1 {
		return nil, fmt.Errorf("isolated kata: shim pid %q is invalid", strings.TrimSpace(string(b)))
	}
	return []int{shim}, nil
}

// parsePPID returns field 4 of a /proc/<pid>/stat line.
func parsePPID(stat string) (int, error) {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return 0, errors.New("malformed stat")
	}
	f := strings.Fields(stat[i+1:])
	if len(f) < 2 {
		return 0, errors.New("malformed stat")
	}
	return strconv.Atoi(f[1])
}

func mergeProcs(a, b []isolatedteardown.ProcRef) []isolatedteardown.ProcRef {
	seen := map[isolatedteardown.ProcRef]bool{}
	var out []isolatedteardown.ProcRef
	for _, p := range append(append([]isolatedteardown.ProcRef(nil), a...), b...) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// TeardownVerifier is isolatedteardown.Verifier's Verify.
type TeardownVerifier interface {
	Verify(ctx context.Context, t isolatedteardown.Target) isolatedteardown.Report
	VerifyContainerGone(ctx context.Context, t isolatedteardown.Target) isolatedteardown.Report
}

// Sink uploads committed outputs idempotently by (sinkKey, digest).
type Sink interface {
	// Lookup returns the receipt of an upload already made for (sinkKey, digest).
	Lookup(ctx context.Context, memberJobID, sinkKey, digest string) (receipt string, found bool, err error)
	Upload(ctx context.Context, memberJobID, sinkKey, digest string, archive io.Reader) (receipt string, err error)
}

// Ops implements the scheduler's IsolatedSandboxOps and IsolatedOutputSink.
type Ops struct {
	L        *Launcher
	Verifier TeardownVerifier
	Sink     Sink // nil: uploads and upload reconciliation fail closed
}

// Teardown kills and deletes the task, container and snapshot, removes C and the
// scratch dir, then runs the independent six-point verifier. verified is true only
// when every check passed.
func (o Ops) Teardown(ctx context.Context, memberJobID, gen string) (bool, error) {
	return o.teardown(ctx, gen, false)
}

// TeardownStarted is Teardown for a generation the ledger shows progressed past
// namespace creation (released, committed, or with evidence): its child netns must
// have existed, so a missing path without a verified_closed record fails closed.
func (o Ops) TeardownStarted(ctx context.Context, memberJobID, gen string) (bool, error) {
	return o.teardown(ctx, gen, true)
}

func (o Ops) teardown(ctx context.Context, gen string, nsExisted bool) (bool, error) {
	if gen == "" {
		return true, nil // nothing was created
	}
	if !isolatedproto.ValidSandboxGeneration(gen) {
		return false, fmt.Errorf("isolated kata: invalid sandbox generation %q", gen)
	}
	l := o.L
	l.mu.Lock()
	sb := l.sbx[gen]
	var ns ChildNS
	if sb != nil {
		ns = sb.ns
	}
	l.mu.Unlock()
	var errs []error
	var procs []isolatedteardown.ProcRef
	nsPath := ""
	if sb != nil {
		errs = append(errs, sb.revokeChannel(ctx, "teardown")) // before the kill
		errs = append(errs, sb.revoke())                       // revoke the release pipe before the kill
		if ns != nil {
			nsPath = ns.Path()
		}
		procs = sb.Procs()
	}
	if nsPath == "" {
		// Restart or orphan: no live handle, derive the bind-mount path.
		p, err := l.cfg.NetNS.Path(gen)
		errs = append(errs, err)
		nsPath = p
	}
	// Record the shim and its descendants (VMM, virtiofsd) from shim.pid before the
	// delete kills them, so the verifier checks those exact instances are gone.
	found, err := l.discoverProcs(ContainerID(gen))
	errs = append(errs, err)
	procs = mergeProcs(procs, found)
	containerSeen := nsExisted || sb != nil && sb.task != nil || len(procs) > 0
	if ctrs, err := l.cfg.Runtime.ListIsolated(ctx); err != nil {
		containerSeen = true // cannot prove no sandbox existed
		errs = append(errs, fmt.Errorf("isolated kata: list isolated containers: %w", err))
	} else {
		for _, c := range ctrs {
			if c.ID == ContainerID(gen) {
				containerSeen = true
			}
		}
	}
	errs = append(errs, l.cfg.Runtime.Delete(ctx, ContainerID(gen)))
	// Observe C's vsock sockets through the retained handle (or the bind mount) after
	// the task is gone and before the handle is closed and C unmounted.
	l.setVerdict(gen, l.observeListeners(gen, nsPath, ns, containerSeen))
	if ns != nil {
		errs = append(errs, ns.Close())
		// A retry in this process must not dump the closed handle: it falls back to
		// the bind mount (if still present) or the durable verified_closed record.
		l.mu.Lock()
		if sb.ns == ns {
			sb.ns = nil
		}
		l.mu.Unlock()
	}
	errs = append(errs, l.cfg.NetNS.Teardown(gen))
	errs = append(errs, os.RemoveAll(l.scratch(gen)))
	if o.Verifier == nil {
		return false, errors.Join(append(errs, errors.New("isolated kata: no teardown verifier"))...)
	}
	markers := []string{ContainerID(gen)}
	if nsPath != "" {
		markers = append(markers, nsPath)
	}
	rep := o.Verifier.Verify(ctx, isolatedteardown.Target{
		Namespace: l.cfg.Runtime.Namespace(), ContainerID: ContainerID(gen),
		Snapshotter: l.cfg.Runtime.Snapshotter(), SnapshotKey: ContainerID(gen),
		SandboxGeneration: gen, Procs: procs, Markers: markers, NetNSPath: nsPath, ScratchDir: l.scratch(gen),
	})
	err = errors.Join(errs...)
	if !rep.Verified {
		return false, errors.Join(err, fmt.Errorf("isolated kata: teardown not verified: %s", failures(rep)))
	}
	if err != nil {
		return false, err
	}
	l.mu.Lock()
	delete(l.sbx, gen)
	delete(l.verdicts, gen)
	l.mu.Unlock()
	return true, nil
}

// CleanOrphans tears down every isolated container, child netns mount and scratch
// dir no live sandbox owns, and fails closed on any error.
func (o Ops) CleanOrphans(ctx context.Context) error {
	l := o.L
	live := map[string]bool{}
	l.mu.Lock()
	for g := range l.sbx {
		live[g] = true
	}
	l.mu.Unlock()
	gens := map[string]bool{}
	ctrs, err := l.cfg.Runtime.ListIsolated(ctx)
	if err != nil {
		return fmt.Errorf("isolated kata: list isolated containers: %w", err)
	}
	var errs []error
	for _, c := range ctrs {
		g := c.Labels[LabelGeneration]
		if !isolatedproto.ValidSandboxGeneration(g) || c.ID != ContainerID(g) {
			errs = append(errs, o.removeUnowned(ctx, c.ID))
			continue
		}
		if !live[g] {
			gens[g] = true
		}
	}
	nss, err := l.cfg.NetNS.Orphans(live)
	if err != nil {
		return fmt.Errorf("isolated kata: list orphan netns: %w", err)
	}
	for _, g := range nss {
		gens[g] = true
	}
	ents, err := os.ReadDir(l.cfg.ScratchRoot)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, e := range ents {
		if !live[e.Name()] {
			if !isolatedproto.ValidSandboxGeneration(e.Name()) {
				errs = append(errs, os.RemoveAll(filepath.Join(l.cfg.ScratchRoot, e.Name())),
					fmt.Errorf("isolated kata: unprovable ownership of scratch entry %q", e.Name()))
				continue
			}
			gens[e.Name()] = true
		}
	}
	for g := range gens {
		ok, err := o.teardown(ctx, g, false)
		if err != nil || !ok {
			errs = append(errs, fmt.Errorf("orphan %s: %w", g, errors.Join(err, errors.New("not verified"))))
		}
	}
	return errors.Join(errs...)
}

// removeUnowned handles an isolated container whose labels do not prove which
// generation owns it: it is deleted best-effort and checked for leftovers, and an
// error is always returned so the node is not considered clean.
func (o Ops) removeUnowned(ctx context.Context, id string) error {
	l := o.L
	errs := []error{fmt.Errorf("isolated kata: unprovable ownership of container %q", id)}
	procs, err := l.discoverProcs(id)
	errs = append(errs, err, l.cfg.Runtime.Delete(ctx, id))
	if o.Verifier == nil {
		return errors.Join(append(errs, errors.New("isolated kata: no teardown verifier"))...)
	}
	rep := o.Verifier.VerifyContainerGone(ctx, isolatedteardown.Target{
		Namespace: l.cfg.Runtime.Namespace(), ContainerID: id,
		Snapshotter: l.cfg.Runtime.Snapshotter(), SnapshotKey: id,
		Procs: procs, Markers: []string{id},
	})
	if !rep.Verified {
		errs = append(errs, fmt.Errorf("isolated kata: removal of %q not verified: %s", id, failures(rep)))
	}
	return errors.Join(errs...)
}

func failures(rep isolatedteardown.Report) string {
	var bad []string
	for _, c := range rep.Checks {
		if !c.OK {
			bad = append(bad, c.Name+": "+c.Detail)
		}
	}
	return strings.Join(bad, "; ")
}
