// SPDX-License-Identifier: Apache-2.0

// Package cloudresults serves the results of jobs that a broker without a disk ran: logs from
// the database and, for what was moved there, from object storage, outputs and spans from
// object storage. To a reader a job looks like the directory it has on a broker with one:
// <step>.log, artifacts/... and <step>/spans/....
package cloudresults

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/results"
)

// Index is what the database knows of the jobs' results.
type Index interface {
	domain.StepLogStore
	domain.StepObjectStore
}

// Objects finds an object of a job's results: the store that has it and its key there. It
// refuses a key that is not of this job.
type Objects interface {
	Object(jobID, objectKey string) (rootdomain.StagingStore, string, error)
}

// Store serves the results.
type Store struct {
	Index   Index
	Objects Objects
}

var (
	_ domain.OutputStore    = Store{}
	_ domain.ArtifactReader = Store{}
	_ domain.SpanSource     = Store{}
)

const logSuffix = ".log"

// maxSpanBytes bounds one span file, as for spans on disk.
const maxSpanBytes = 4 << 20

// file is a file of a job's results.
type file struct {
	path     string
	size     int64
	modified time.Time
	log      string             // the step, for a log
	object   *domain.StepObject // else the object
}

// files lists a job's files by path.
func (s Store) files(ctx context.Context, jobID string) ([]file, error) {
	if !domain.ValidID(jobID) {
		return nil, domain.ErrOutputPath
	}
	logs, err := s.Index.StepLogs(ctx, jobID)
	if err != nil {
		return nil, err
	}
	objs, err := s.Index.StepObjects(ctx, jobID)
	if err != nil {
		return nil, err
	}
	var out []file
	for _, l := range logs {
		out = append(out, file{path: l.Step + logSuffix, size: l.Bytes, modified: l.UpdatedAt, log: l.Step})
	}
	for i, o := range objs {
		name := o.Name
		if o.Kind == domain.StepObjectSpan {
			name = path.Join(o.Step, "spans", o.Name+".json")
		}
		out = append(out, file{path: name, size: o.Size, modified: o.CreatedAt, object: &objs[i]})
	}
	if len(out) == 0 {
		return nil, domain.ErrNotFound
	}
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out, nil
}

// find returns the file rel, or says that rel is a directory.
func (s Store) find(ctx context.Context, jobID, rel string) (f file, dir bool, err error) {
	if rel, err = results.CleanRel(rel); err != nil {
		return file{}, false, err
	}
	files, err := s.files(ctx, jobID)
	if err != nil {
		return file{}, false, err
	}
	if rel == "." {
		return file{}, true, nil
	}
	for _, f := range files {
		if f.path == rel {
			return f, false, nil
		}
		dir = dir || strings.HasPrefix(f.path, rel+"/")
	}
	if !dir {
		return file{}, false, domain.ErrNotFound
	}
	return file{}, true, nil
}

// Stat implements domain.OutputStore.
func (s Store) Stat(ctx context.Context, jobID, rel string) (domain.OutputEntry, error) {
	f, dir, err := s.find(ctx, jobID, rel)
	if err != nil {
		return domain.OutputEntry{}, err
	}
	if dir {
		return domain.OutputEntry{Name: path.Base(path.Clean(rel)), Kind: domain.OutputDir}, nil
	}
	return domain.OutputEntry{Name: path.Base(f.path), Kind: domain.OutputFile, Size: f.size, Modified: f.modified}, nil
}

// List implements domain.OutputStore.
func (s Store) List(ctx context.Context, jobID, rel string, limit int) ([]domain.OutputEntry, bool, error) {
	rel, err := results.CleanRel(rel)
	if err != nil {
		return nil, false, err
	}
	files, err := s.files(ctx, jobID)
	if err != nil {
		return nil, false, err
	}
	prefix := ""
	if rel != "." {
		prefix = rel + "/"
	}
	byName := map[string]domain.OutputEntry{}
	for _, f := range files {
		if f.path == rel {
			return nil, false, domain.ErrOutputPath // a file
		}
		rest, ok := strings.CutPrefix(f.path, prefix)
		if !ok {
			continue
		}
		name, _, sub := strings.Cut(rest, "/")
		e := domain.OutputEntry{Name: name, Kind: domain.OutputFile, Size: f.size, Modified: f.modified}
		if sub {
			e.Kind, e.Size = domain.OutputDir, 0
			if old := byName[name]; old.Modified.After(e.Modified) {
				e.Modified = old.Modified
			}
		}
		byName[name] = e
	}
	if len(byName) == 0 {
		return nil, false, domain.ErrNotFound
	}
	out := make([]domain.OutputEntry, 0, len(byName))
	for _, e := range byName {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if limit > 0 && len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}

// Read implements domain.OutputStore.
func (s Store) Read(ctx context.Context, jobID, rel string, q domain.OutputQuery) (domain.OutputRead, error) {
	if err := results.CheckQuery(rel, q); err != nil {
		return domain.OutputRead{}, err
	}
	f, dir, err := s.find(ctx, jobID, rel)
	if err != nil {
		return domain.OutputRead{}, err
	}
	if dir {
		return domain.OutputRead{}, domain.ErrOutputPath
	}
	if f.object == nil {
		return results.ReadPlain(f.size, q, func(off, n int64) ([]byte, error) { return s.readLog(ctx, jobID, f.log, off, n) })
	}
	if q.Decompress {
		r, err := s.open(ctx, jobID, *f.object)
		if err != nil {
			return domain.OutputRead{}, err
		}
		defer func() { _ = r.Close() }()
		zr, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(128<<20))
		if err != nil {
			return domain.OutputRead{}, err
		}
		defer zr.Close()
		return results.ReadUnpacked(zr, q)
	}
	return results.ReadPlain(f.size, q, func(off, n int64) ([]byte, error) { return s.readObject(ctx, jobID, *f.object, off, n) })
}

// readLog reads [off, off+n) of a step's log, which has at least that many bytes: from the
// segments that hold it, then from the chunks that come after the last segment. Both are of
// one view of the database, so a segment made meanwhile neither hides nor repeats a byte.
func (s Store) readLog(ctx context.Context, jobID, step string, off, n int64) ([]byte, error) {
	view, err := s.Index.ReadStepLog(ctx, jobID, step, off, n)
	if err != nil {
		return nil, err
	}
	out, end := make([]byte, 0, n), off+n
	take := func(start int64, data []byte) error {
		pos := off + int64(len(out))
		if start > pos {
			return fmt.Errorf("the log of %s/%s has a gap at %d", jobID, step, pos)
		}
		if skip := pos - start; skip < int64(len(data)) {
			out = append(out, data[skip:min(int64(len(data)), end-start)]...)
		}
		return nil
	}
	for _, seg := range view.Segments {
		if seg.Start >= end {
			break
		}
		data, err := s.segment(ctx, jobID, seg)
		if err != nil {
			return nil, err
		}
		if err := take(seg.Start, data); err != nil {
			return nil, err
		}
	}
	for _, c := range view.Chunks {
		if c.Start >= end {
			break
		}
		if err := take(c.Start, c.Data); err != nil {
			return nil, err
		}
	}
	if int64(len(out)) != n {
		return nil, fmt.Errorf("the log of %s/%s ends at %d, not at %d", jobID, step, off+int64(len(out)), end)
	}
	return out, nil
}

// segment reads a whole segment and checks its digest.
func (s Store) segment(ctx context.Context, jobID string, seg domain.StepLogSegment) ([]byte, error) {
	store, key, err := s.Objects.Object(jobID, seg.ObjectKey)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if _, err := store.Download(ctx, key, &b, seg.End-seg.Start); err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(b.Bytes()); hex.EncodeToString(sum[:]) != seg.SHA256 {
		return nil, errors.New("a log segment does not have the recorded content")
	}
	return b.Bytes(), nil
}

// readObject reads a part of an object.
func (s Store) readObject(ctx context.Context, jobID string, o domain.StepObject, off, n int64) ([]byte, error) {
	store, key, err := s.Objects.Object(jobID, o.ObjectKey)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if rr, ok := store.(rootdomain.RangeReader); ok {
		if _, err := rr.DownloadRange(ctx, key, &b, o.Offset+off, n); err != nil {
			return nil, notFound(err)
		}
	} else {
		return nil, fmt.Errorf("the %s store cannot read a part of an object", store.Kind())
	}
	if int64(b.Len()) != n {
		return nil, fmt.Errorf("object %s is shorter than recorded", o.Name)
	}
	return b.Bytes(), nil
}

func notFound(err error) error {
	if errors.Is(err, rootdomain.ErrStagingNotFound) {
		return domain.ErrNotFound
	}
	return err
}

// stream is an object being read; Close ends the download.
type stream struct {
	*io.PipeReader
	cancel context.CancelFunc
}

func (r stream) Close() error { r.cancel(); return r.PipeReader.Close() }

// open reads an object from its start, checking its digest at the end.
func (s Store) open(ctx context.Context, jobID string, o domain.StepObject) (io.ReadCloser, error) {
	store, key, err := s.Objects.Object(jobID, o.ObjectKey)
	if err != nil {
		return nil, err
	}
	if _, found, err := store.Stat(ctx, key); err != nil {
		return nil, err
	} else if !found {
		return nil, domain.ErrNotFound
	}
	ctx, cancel := context.WithCancel(ctx)
	pr, pw := io.Pipe()
	go func() {
		h := sha256.New()
		_, err := store.Download(ctx, key, io.MultiWriter(pw, h), max(o.Size, 1))
		if err == nil && hex.EncodeToString(h.Sum(nil)) != o.SHA256 {
			err = fmt.Errorf("output %s does not have the recorded content", o.Name)
		}
		_ = pw.CloseWithError(err)
	}()
	return stream{PipeReader: pr, cancel: cancel}, nil
}

// OpenFile implements domain.ArtifactReader. It opens outputs, not logs.
func (s Store) OpenFile(ctx context.Context, jobID, rel string) (io.ReadCloser, int64, error) {
	f, dir, err := s.find(ctx, jobID, rel)
	if err != nil {
		return nil, 0, err
	}
	if dir || f.object == nil {
		return nil, 0, domain.ErrOutputPath
	}
	r, err := s.open(ctx, jobID, *f.object)
	return r, f.size, err
}

// RemoveDir implements domain.ArtifactReader: rel can only be the artifacts directory. The
// spans in it go too; the database has had their content since the job ended.
func (s Store) RemoveDir(ctx context.Context, jobID, rel string) error {
	if rel, err := results.CleanRel(rel); err != nil || rel != domain.ArtifactsDir {
		return domain.ErrOutputPath
	}
	objs, err := s.Index.StepObjects(ctx, jobID)
	if err != nil {
		return err
	}
	done := map[string]bool{}
	for _, o := range objs {
		dir := path.Dir(o.ObjectKey) + "/" // it holds only files of one collection
		if done[dir] {
			continue
		}
		done[dir] = true
		store, key, err := s.Objects.Object(jobID, dir)
		if err != nil {
			return err
		}
		if err := store.DeletePrefix(ctx, key); err != nil {
			return err
		}
	}
	return errors.Join(s.Index.RemoveStepObjects(ctx, jobID, domain.StepObjectOutput), s.Index.RemoveStepObjects(ctx, jobID, domain.StepObjectSpan))
}

// ReadSpans implements domain.SpanSource. dir is <root>/<job>/<step>.
func (s Store) ReadSpans(ctx context.Context, dir string, skip func(string) bool, fn func(string, map[string]any)) error {
	jobID, step := path.Base(path.Dir(dir)), path.Base(dir)
	objs, err := s.Index.StepObjects(ctx, jobID)
	if err != nil {
		return err
	}
	for _, o := range objs {
		if o.Kind != domain.StepObjectSpan || o.Step != step || o.Size == 0 || o.Size > maxSpanBytes || skip(o.Name) {
			continue
		}
		b, err := s.readObject(ctx, jobID, o, 0, o.Size)
		if err != nil {
			return err
		}
		var raw map[string]any
		if json.Unmarshal(b, &raw) == nil && raw != nil {
			fn(o.Name, raw)
		}
	}
	return nil
}

// ReadProgress implements domain.SpanSource: a cloud task reports no progress file.
func (Store) ReadProgress(context.Context, string) ([]byte, time.Time, bool) {
	return nil, time.Time{}, false
}

// RequestPause implements domain.SpanSource: a cloud task cannot be paused.
func (Store) RequestPause(context.Context, string, time.Time, string) error {
	return errors.New("a cloud step cannot be paused")
}

// ClearPause implements domain.SpanSource.
func (Store) ClearPause(context.Context, string) error { return nil }
