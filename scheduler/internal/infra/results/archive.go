// SPDX-License-Identifier: Apache-2.0
package results

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Archive is the results of all jobs where a part of them is in the database. A job that runs
// writes files under Files.Root; Run moves them to the database once the job has ended. Every
// read looks at the files first, so it finds a job before, during and after its move.
type Archive struct {
	Files  Outputs
	Stored Database
	Reader // spans, progress and pause requests of running steps
	// Ended says when a job ended; ok is false for one that runs or is not known here.
	Ended func(ctx context.Context, jobID string) (at time.Time, ok bool)
	// MaxJob bounds the files of one job (bytes); a job with more keeps its files.
	MaxJob int64
	// Settle is how long after its end, and after the last change of its files, a job is
	// moved (default 2 minutes): what is written late is moved with the rest.
	Settle time.Duration
	Log    *slog.Logger

	mu     sync.Mutex
	moving string          // the job that is being moved
	kept   map[string]bool // the jobs whose files stay, until the daemon starts again
}

var (
	_ domain.OutputStore    = (*Archive)(nil)
	_ domain.ArtifactReader = (*Archive)(nil)
	_ domain.SpanSource     = (*Archive)(nil)
)

// either returns what files finds, or what the database has when there is no such file.
func either[T any](files, stored func() (T, error)) (T, error) {
	v, err := files()
	if !errors.Is(err, domain.ErrNotFound) {
		return v, err
	}
	return stored()
}

// Stat implements domain.OutputStore.
func (a *Archive) Stat(ctx context.Context, jobID, rel string) (domain.OutputEntry, error) {
	return either(func() (domain.OutputEntry, error) { return a.Files.Stat(ctx, jobID, rel) },
		func() (domain.OutputEntry, error) { return a.Stored.Stat(ctx, jobID, rel) })
}

// Read implements domain.OutputStore.
func (a *Archive) Read(ctx context.Context, jobID, rel string, q domain.OutputQuery) (domain.OutputRead, error) {
	return either(func() (domain.OutputRead, error) { return a.Files.Read(ctx, jobID, rel, q) },
		func() (domain.OutputRead, error) { return a.Stored.Read(ctx, jobID, rel, q) })
}

// List implements domain.OutputStore. While a job is moved its directory is in both places.
func (a *Archive) List(ctx context.Context, jobID, rel string, limit int) ([]domain.OutputEntry, bool, error) {
	files, _, err := a.Files.List(ctx, jobID, rel, 0)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return nil, false, err
	}
	stored, _, serr := a.Stored.List(ctx, jobID, rel, 0)
	if serr != nil && (err != nil || !errors.Is(serr, domain.ErrNotFound)) {
		return nil, false, serr
	}
	byName := make(map[string]domain.OutputEntry, len(files)+len(stored))
	for _, list := range [][]domain.OutputEntry{stored, files} {
		for _, e := range list {
			byName[e.Name] = e
		}
	}
	return listing(byName, limit)
}

// OpenFile implements domain.ArtifactReader.
func (a *Archive) OpenFile(ctx context.Context, jobID, rel string) (io.ReadCloser, int64, error) {
	r, n, err := a.Files.OpenFile(ctx, jobID, rel)
	if !errors.Is(err, domain.ErrNotFound) {
		return r, n, err
	}
	return a.Stored.OpenFile(ctx, jobID, rel)
}

// RemoveDir implements domain.ArtifactReader. It does not wait for a move of the same job.
func (a *Archive) RemoveDir(ctx context.Context, jobID, rel string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.moving == jobID {
		return errors.New("the job's results are being moved to the database; try again later")
	}
	return errors.Join(a.Files.RemoveDir(ctx, jobID, rel), a.Stored.RemoveDir(ctx, jobID, rel))
}

// ReadSpans implements domain.SpanSource.
func (a *Archive) ReadSpans(ctx context.Context, dir string, skip func(string) bool, fn func(string, map[string]any)) error {
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return a.Stored.ReadSpans(ctx, dir, skip, fn)
	}
	return a.Reader.ReadSpans(ctx, dir, skip, fn)
}

// Run moves the results of ended jobs to the database until ctx ends.
func (a *Archive) Run(ctx context.Context, every time.Duration) {
	if err := a.Stored.Blobs.DropUnnamedBlobs(ctx); err != nil && ctx.Err() == nil {
		a.Log.Warn("what an interrupted move left in the database is not dropped", "error", err)
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		a.Sweep(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Sweep moves the results of every ended job once.
func (a *Archive) Sweep(ctx context.Context) {
	dirs, err := os.ReadDir(a.Files.Root)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			a.Log.Warn("results not moved to the database", "error", err)
		}
		return
	}
	for _, d := range dirs {
		id := d.Name()
		if ctx.Err() != nil {
			return
		}
		if !d.IsDir() || !domain.ValidID(id) || a.kept[id] {
			continue
		}
		at, ok := a.Ended(ctx, id)
		if !ok || time.Since(at) < a.settle() {
			continue
		}
		switch err := a.move(ctx, id); {
		case err == nil, errors.Is(err, errUnsettled), ctx.Err() != nil:
		case errors.Is(err, errKeep), errors.Is(err, fs.ErrPermission), errors.Is(err, domain.ErrBlobConflict), errors.Is(err, domain.ErrBlobTooLarge):
			if a.kept == nil {
				a.kept = map[string]bool{}
			}
			a.kept[id] = true
			a.Log.Warn("the job's results stay files", "job", id, "error", err)
		default:
			a.Log.Warn("the job's results are not moved to the database yet", "job", id, "error", err)
		}
	}
}

var (
	errUnsettled = errors.New("the files changed a moment ago")
	errKeep      = errors.New("the files cannot be moved")
)

func (a *Archive) settle() time.Duration {
	if a.Settle > 0 {
		return a.Settle
	}
	return 2 * time.Minute
}

// move stores a job's files and then deletes them. The names of all files are written at
// once, so a stop at any point leaves either all files, or some that are stored already.
func (a *Archive) move(ctx context.Context, jobID string) (err error) {
	a.mu.Lock()
	a.moving = jobID
	a.mu.Unlock()
	defer func() { a.mu.Lock(); a.moving = ""; a.mu.Unlock() }()

	root, _, err := a.Files.job(jobID)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	found, err := a.scan(root)
	if err != nil {
		return err
	}
	files := make([]domain.BlobFile, 0, len(found))
	named := false
	defer func() {
		if !named {
			for _, f := range files {
				err = errors.Join(err, a.Stored.Blobs.DropBlobs(context.WithoutCancel(ctx), f.Blob.ID))
			}
		}
	}()
	for _, e := range found {
		f := domain.BlobFile{Path: e.path, Kind: kindOf(e.info.Mode()), Mode: uint32(e.info.Mode().Perm()), Modified: e.info.ModTime()}
		if f.Kind == domain.OutputFile {
			if f.Blob, err = a.store(ctx, root, e); err != nil {
				return err
			}
		}
		files = append(files, f)
	}
	if err := a.Stored.Blobs.AddBlobFiles(ctx, domain.BlobResults, jobID, files); err != nil {
		return err
	}
	named = true
	for i := len(found) - 1; i >= 0; i-- { // a directory comes before what is in it
		e := found[i]
		if e.path == "." || !unchanged(root, e) {
			continue
		}
		if err := root.Remove(e.path); err != nil && !e.info.IsDir() {
			return fmt.Errorf("%w: they are stored, but not deleted: %w", errKeep, err)
		}
	}
	if err := os.Remove(filepath.Join(a.Files.Root, jobID)); err != nil && !errors.Is(err, syscall.ENOTEMPTY) {
		return fmt.Errorf("%w: they are stored, but not deleted: %w", errKeep, err)
	}
	return nil
}

// found is an entry of a job's directory.
type found struct {
	path string
	info fs.FileInfo
}

// scan lists a job's directory, without following links.
func (a *Archive) scan(root *os.Root) ([]found, error) {
	var out []found
	var total int64
	err := fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !utf8.ValidString(name) {
			return fmt.Errorf("%w: the name %q is not UTF-8", errKeep, name)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			if time.Since(info.ModTime()) < a.settle() {
				return errUnsettled
			}
			if total += info.Size(); total > a.MaxJob {
				return fmt.Errorf("%w: they are more than %d bytes (blobs.max_job_mib)", errKeep, a.MaxJob)
			}
		}
		out = append(out, found{name, info})
		return nil
	})
	return out, err
}

func (a *Archive) store(ctx context.Context, root *os.Root, e found) (domain.Blob, error) {
	f, err := root.OpenFile(e.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return domain.Blob{}, err
	}
	defer func() { _ = f.Close() }()
	if st, err := f.Stat(); err != nil || !os.SameFile(st, e.info) {
		return domain.Blob{}, errors.Join(errUnsettled, err)
	}
	b, err := a.Stored.Blobs.WriteBlob(ctx, f, a.MaxJob)
	if err != nil {
		return b, err
	}
	if b.Size != e.info.Size() || !unchanged(root, e) {
		return domain.Blob{}, errors.Join(errUnsettled, a.Stored.Blobs.DropBlobs(context.WithoutCancel(ctx), b.ID))
	}
	return b, nil
}

// unchanged reports whether an entry is what the scan found.
func unchanged(root *os.Root, e found) bool {
	st, err := root.Lstat(e.path)
	if err != nil || !os.SameFile(st, e.info) {
		return false
	}
	return st.IsDir() || (st.Size() == e.info.Size() && st.ModTime().Equal(e.info.ModTime()))
}

func kindOf(m fs.FileMode) string {
	switch {
	case m&fs.ModeSymlink != 0:
		return domain.OutputLink
	case m.IsDir():
		return domain.OutputDir
	case m.IsRegular():
		return domain.OutputFile
	}
	return domain.OutputOther
}
