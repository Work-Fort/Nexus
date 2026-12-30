// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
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
	"strings"
	"syscall"

	"github.com/Work-Fort/Nexus/internal/infra/isolatedproto"
)

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// safeComponent reports whether s is usable as a single path component.
func safeComponent(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, "/\x00")
}

// stagedPath is <StagedRoot>/<memberJobID>/<gen>.tar.
func (l *Launcher) stagedPath(memberJobID, gen string) (string, error) {
	if !safeComponent(memberJobID) || !isolatedproto.ValidSandboxGeneration(gen) {
		return "", fmt.Errorf("isolated kata: invalid member job id %q or generation %q", memberJobID, gen)
	}
	return filepath.Join(l.cfg.StagedRoot, memberJobID, gen+".tar"), nil
}

// stage atomically and durably archives outDir as the staged archive of the
// generation and returns its SHA-256.
func (l *Launcher) stage(memberJobID, gen, outDir string) (digest string, err error) {
	dst, err := l.stagedPath(memberJobID, gen)
	if err != nil {
		return "", err
	}
	l.stagedMu.Lock()
	defer l.stagedMu.Unlock()
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("isolated kata: staged dir: %w", err)
	}
	tmp, err := os.MkdirTemp(dir, ".tmp-*")
	if err != nil {
		return "", fmt.Errorf("isolated kata: staged temp: %w", err)
	}
	defer func() { err = errors.Join(err, os.RemoveAll(tmp)) }()
	part := filepath.Join(tmp, "archive.tar")
	digest, err = ArchiveOutput(outDir, part) // fsyncs the file
	if err != nil {
		return "", err
	}
	if err := os.Rename(part, dst); err != nil {
		return "", err
	}
	// The job dir, and the dirs that may have just gained an entry above it.
	for _, d := range []string{dir, l.cfg.StagedRoot, filepath.Dir(l.cfg.StagedRoot)} {
		if err := syncDir(d); err != nil {
			return "", err
		}
	}
	return digest, nil
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

// DiscardStaged deletes the staged archive of a generation, and the member job dir
// if it is then empty. Call it only once the verified receipt is persisted.
func (o Ops) DiscardStaged(_ context.Context, memberJobID, gen string) error {
	path, err := o.L.stagedPath(memberJobID, gen)
	if err != nil {
		return err
	}
	o.L.stagedMu.Lock()
	defer o.L.stagedMu.Unlock()
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("isolated kata: discard staged archive: %w", err)
	}
	dir := filepath.Dir(path)
	err = os.Remove(dir)
	switch {
	case err == nil:
		return syncDir(o.L.cfg.StagedRoot)
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case errors.Is(err, syscall.ENOTEMPTY), errors.Is(err, syscall.EEXIST):
		return syncDir(dir)
	}
	return fmt.Errorf("isolated kata: discard staged dir: %w", err)
}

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

// ReconcileUpload returns the verified receipt of (sinkKey, digest), uploading the
// staged archive of the generation if the sink has none.
func (o Ops) ReconcileUpload(ctx context.Context, memberJobID, gen, sinkKey, digest string) (string, error) {
	return o.upload(ctx, memberJobID, gen, sinkKey, digest)
}

// Upload uploads the staged archive of the generation that produced digest.
func (o Ops) Upload(ctx context.Context, memberJobID, gen, sinkKey, digest string) (string, error) {
	return o.upload(ctx, memberJobID, gen, sinkKey, digest)
}

func (o Ops) upload(ctx context.Context, memberJobID, gen, sinkKey, digest string) (string, error) {
	if o.Sink == nil {
		return "", errors.New("isolated kata: no output sink")
	}
	if !hex64.MatchString(digest) || sinkKey == "" || !safeComponent(memberJobID) || !isolatedproto.ValidSandboxGeneration(gen) {
		return "", errors.New("isolated kata: invalid member job, generation, sink key or digest")
	}
	if r, found, err := o.Sink.Lookup(ctx, memberJobID, sinkKey, digest); err != nil {
		return "", err
	} else if found {
		return checkReceipt(r, digest)
	}
	path, err := o.L.stagedPath(memberJobID, gen)
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", fmt.Errorf("isolated kata: staged archive: %w", err)
	}
	defer f.Close()
	// Verify the whole archive before any byte reaches the sink.
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("isolated kata: staged archive: %w", err)
	}
	if hex.EncodeToString(h.Sum(nil)) != digest {
		return "", errors.New("isolated kata: staged archive does not match the committed digest")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	h.Reset()
	r, err := o.Sink.Upload(ctx, memberJobID, sinkKey, digest, io.TeeReader(f, h))
	if err != nil {
		return "", err
	}
	if hex.EncodeToString(h.Sum(nil)) != digest {
		return "", errors.New("isolated kata: archive changed during upload")
	}
	return checkReceipt(r, digest)
}

// CleanStaged scans <StagedRoot>/<memberJobID>/: it removes every interrupted .tmp-*
// entry, every <gen>.tar that keep rejects, and every entry that is not a staged
// archive, keeps every archive keep accepts untouched, removes job dirs left empty,
// and syncs every dir it changed.
func (o Ops) CleanStaged(_ context.Context, keep func(memberJobID, gen string) bool) error {
	l := o.L
	if keep == nil {
		return errors.New("isolated kata: staged cleanup needs a keep set")
	}
	l.stagedMu.Lock()
	defer l.stagedMu.Unlock()
	jobs, err := os.ReadDir(l.cfg.StagedRoot)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("isolated kata: staged root: %w", err)
	}
	var errs []error
	rootChanged := false
	for _, j := range jobs {
		jdir := filepath.Join(l.cfg.StagedRoot, j.Name())
		if !j.IsDir() || !safeComponent(j.Name()) || strings.HasPrefix(j.Name(), ".tmp-") {
			errs = append(errs, os.RemoveAll(jdir))
			rootChanged = true
			continue
		}
		ents, err := os.ReadDir(jdir)
		if err != nil {
			errs = append(errs, fmt.Errorf("isolated kata: staged dir %s: %w", j.Name(), err))
			continue
		}
		changed, kept := false, 0
		for _, e := range ents {
			gen, isTar := strings.CutSuffix(e.Name(), ".tar")
			if isTar && e.Type().IsRegular() && isolatedproto.ValidSandboxGeneration(gen) && keep(j.Name(), gen) {
				kept++
				continue
			}
			if err := os.RemoveAll(filepath.Join(jdir, e.Name())); err != nil {
				errs = append(errs, fmt.Errorf("isolated kata: remove staged %s/%s: %w", j.Name(), e.Name(), err))
				kept++
				continue
			}
			changed = true
		}
		if kept == 0 {
			if err := os.Remove(jdir); err != nil {
				errs = append(errs, fmt.Errorf("isolated kata: remove staged dir %s: %w", j.Name(), err))
			} else {
				rootChanged = true
				continue
			}
		}
		if changed {
			errs = append(errs, syncDir(jdir))
		}
	}
	if rootChanged {
		errs = append(errs, syncDir(l.cfg.StagedRoot))
	}
	return errors.Join(errs...)
}
