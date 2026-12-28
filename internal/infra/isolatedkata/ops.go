// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Work-Fort/Nexus/internal/infra/isolatedteardown"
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
	b, err := os.ReadFile(l.cfg.Runtime.ShimPIDFile(id))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("isolated kata: shim pid: %w", err)
	}
	shim, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || shim <= 1 {
		return nil, fmt.Errorf("isolated kata: shim pid %q is invalid", strings.TrimSpace(string(b)))
	}
	root := l.cfg.ProcRoot
	st, err := l.cfg.StartTime(root, shim)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil // shim gone; the marker scan still checks for leftovers
	}
	if err != nil {
		return nil, fmt.Errorf("isolated kata: shim %d: %w", shim, err)
	}
	out := []isolatedteardown.ProcRef{{PID: shim, StartTime: st}}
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
		seen := map[int]bool{}
		for p := parent[pid]; p > 1 && !seen[p]; p = parent[p] {
			seen[p] = true
			if p == shim {
				if t, err := l.cfg.StartTime(root, pid); err == nil {
					out = append(out, isolatedteardown.ProcRef{PID: pid, StartTime: t})
				}
				break
			}
		}
	}
	return out, nil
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

func procStartTime(procRoot string, pid int) (uint64, error) {
	b, err := os.ReadFile(filepath.Join(procRoot, fmt.Sprint(pid), "stat"))
	if err != nil {
		return 0, err
	}
	return isolatedteardown.ParseStartTime(string(b))
}

// TeardownVerifier is isolatedteardown.Verifier's Verify.
type TeardownVerifier interface {
	Verify(ctx context.Context, t isolatedteardown.Target) isolatedteardown.Report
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
	if gen == "" {
		return true, nil // nothing was created
	}
	if !genRe.MatchString(gen) {
		return false, fmt.Errorf("isolated kata: invalid sandbox generation %q", gen)
	}
	l := o.L
	l.mu.Lock()
	sb := l.sbx[gen]
	l.mu.Unlock()
	var errs []error
	var procs []isolatedteardown.ProcRef
	nsPath := ""
	if sb != nil {
		if sb.task != nil {
			_ = sb.task.Stdin().Close() // revoke the release pipe before the kill
		}
		if sb.ns != nil {
			nsPath = sb.ns.Path()
			errs = append(errs, sb.ns.Close())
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
	errs = append(errs, l.cfg.Runtime.Delete(ctx, ContainerID(gen)))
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
		var bad []string
		for _, c := range rep.Checks {
			if !c.OK {
				bad = append(bad, c.Name+": "+c.Detail)
			}
		}
		return false, errors.Join(err, fmt.Errorf("isolated kata: teardown not verified: %s", strings.Join(bad, "; ")))
	}
	if err != nil {
		return false, err
	}
	l.mu.Lock()
	delete(l.sbx, gen)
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
		if live[g] {
			continue
		}
		if !genRe.MatchString(g) || c.ID != ContainerID(g) {
			// unknown shape: delete by id, then verify via the generation-less path
			errs = append(errs, l.cfg.Runtime.Delete(ctx, c.ID))
			continue
		}
		gens[g] = true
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
			if !genRe.MatchString(e.Name()) {
				errs = append(errs, os.RemoveAll(filepath.Join(l.cfg.ScratchRoot, e.Name())))
				continue
			}
			gens[e.Name()] = true
		}
	}
	for g := range gens {
		ok, err := o.Teardown(ctx, "", g)
		if err != nil || !ok {
			errs = append(errs, fmt.Errorf("orphan %s: %w", g, errors.Join(err, errors.New("not verified"))))
		}
	}
	return errors.Join(errs...)
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

type receipt struct {
	Digest string `json:"digest"`
}

func checkReceipt(r, digest string) (string, error) {
	var rc receipt
	if err := json.Unmarshal([]byte(r), &rc); err != nil {
		return "", fmt.Errorf("isolated kata: receipt: %w", err)
	}
	if rc.Digest != digest {
		return "", fmt.Errorf("isolated kata: receipt digest %q is not %q", rc.Digest, digest)
	}
	return r, nil
}

// ReconcileUpload returns the verified receipt of (sinkKey, digest), re-uploading the
// archive if the sink has none and the archive is still present and matches.
func (o Ops) ReconcileUpload(ctx context.Context, memberJobID, sinkKey, digest string) (string, error) {
	if o.Sink == nil {
		return "", errors.New("isolated kata: no output sink")
	}
	if !hex64.MatchString(digest) || sinkKey == "" {
		return "", errors.New("isolated kata: invalid sink key or digest")
	}
	r, found, err := o.Sink.Lookup(ctx, memberJobID, sinkKey, digest)
	if err != nil {
		return "", err
	}
	if found {
		return checkReceipt(r, digest)
	}
	return "", fmt.Errorf("isolated kata: no upload for %s and the output is gone", sinkKey)
}

// Upload uploads the final archive of the generation that produced digest.
func (o Ops) Upload(ctx context.Context, memberJobID, sinkKey, digest string) (string, error) {
	if o.Sink == nil {
		return "", errors.New("isolated kata: no output sink")
	}
	if r, found, err := o.Sink.Lookup(ctx, memberJobID, sinkKey, digest); err != nil {
		return "", err
	} else if found {
		return checkReceipt(r, digest)
	}
	path, err := o.archiveFor(memberJobID, digest)
	if err != nil {
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	r, err := o.Sink.Upload(ctx, memberJobID, sinkKey, digest, io.TeeReader(f, h))
	if err != nil {
		return "", err
	}
	if hex.EncodeToString(h.Sum(nil)) != digest {
		return "", errors.New("isolated kata: archive changed after commit")
	}
	return checkReceipt(r, digest)
}

func (o Ops) archiveFor(memberJobID, digest string) (string, error) {
	o.L.mu.Lock()
	defer o.L.mu.Unlock()
	for _, sb := range o.L.sbx {
		if sb.memberJobID == memberJobID && sb.step.Final {
			return filepath.Join(sb.scratch, "output.tar"), nil
		}
	}
	return "", fmt.Errorf("isolated kata: no final output for %s", memberJobID)
}
