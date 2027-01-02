// SPDX-License-Identifier: Apache-2.0
package steprun

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/Work-Fort/Nexus/internal/cloudstage"
	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

var _ domain.CloudResults = (*Mux)(nil)

// nodeUnit is the unit of what the broker itself does for a job: it only names the pool whose
// store the log goes to.
func (r *RemoteRunner) nodeUnit() string { return CloudUnit(r.Pool, "node", 0) }

// limitBuffer is a buffer that refuses to grow past max. The buffer is not embedded: its other
// writing methods would pass the limit by.
type limitBuffer struct {
	buf bytes.Buffer
	max int64
}

func (b *limitBuffer) Write(p []byte) (int, error) {
	if int64(b.buf.Len()+len(p)) > b.max {
		return 0, ErrArchiveTooLarge
	}
	return b.buf.Write(p)
}

// maxSourceLog bounds what is kept of a fetch's output.
const maxSourceLog = 256 << 10

// tailWriter keeps the last maxSourceLog bytes.
type tailWriter struct{ b []byte }

func (w *tailWriter) Write(p []byte) (int, error) {
	w.b = append(w.b, p...)
	if over := len(w.b) - maxSourceLog; over > 0 {
		w.b = append(w.b[:0], w.b[over:]...)
	}
	return len(p), nil
}

// pack lets one checkout at a time be held in memory.
func (s *Stored) pack(ctx context.Context) (release func(), err error) {
	s.once.Do(func() { s.packing = make(chan struct{}, 1) })
	select {
	case s.packing <- struct{}{}:
		return func() { <-s.packing }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// note stores a log written here, not by a task, and moves it to an object at once; if that
// fails the archiver does it later.
func (r *RemoteRunner) note(ctx context.Context, job, step string, text []byte) error {
	if err := r.Stored.note(ctx, job, step, text); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := r.archiveLog(ctx, job, step, 1); err != nil && !errors.Is(err, domain.ErrNotFound) {
		r.logger().Warn("cloud job's log not moved to object storage yet", "job", job, "step", step, "error", err)
	}
	return nil
}

func (r *RemoteRunner) sourcePrefix(job string) string { return r.resultsPrefix(job) + "source/" }

func (r *RemoteRunner) fetchSource(ctx context.Context, job, step string, req domain.FetchRequest) (string, domain.CloudSource, error) {
	var src domain.CloudSource
	if err := r.Stored.Steps.StartStepRun(ctx, job, step, r.nodeUnit()); err != nil {
		return "", src, err
	}
	release, err := r.Stored.pack(ctx)
	if err != nil {
		return "", src, err
	}
	defer release()
	log, buf := &tailWriter{}, &limitBuffer{max: r.Stored.maxSource()}
	commit, err := r.Stored.Source.Archive(ctx, req, buf, log)
	if err != nil {
		_, _ = fmt.Fprintf(log, "fetch failed: %v\n", err)
	}
	if nerr := r.note(context.WithoutCancel(ctx), job, step, log.b); nerr != nil {
		r.logger().Warn("cloud build: the fetch log is not stored", "job", job, "error", nerr)
	}
	if err != nil {
		return "", src, err
	}
	sum := sha256.Sum256(buf.buf.Bytes())
	src = domain.CloudSource{SHA256: hex.EncodeToString(sum[:]), Bytes: int64(buf.buf.Len())}
	src.Key = r.sourcePrefix(job) + src.SHA256 + ".tar.zst"
	if err := r.leading(ctx); err != nil {
		return "", src, err
	}
	if err := r.Store.Upload(ctx, src.Key, bytes.NewReader(buf.buf.Bytes()), src.Bytes); err != nil {
		return "", src, reasonErr(ReasonCloudStaging, fmt.Errorf("upload the source: %w", err))
	}
	return commit, src, nil
}

// maxCollectEntries bounds the files of one job's outputs.
const maxCollectEntries = 100_000

// collect reads the task's output archive as a stream and uploads each file it keeps as an
// object of its own, so neither disk nor memory ever holds more than a piece of one. The
// index is written last, all files at once: a collection that stops before that is done again.
func (r *RemoteRunner) collect(ctx context.Context, task string, c domain.CloudCollect) ([]domain.Artifact, error) {
	kept, err := r.Stored.Steps.StepObjects(ctx, c.JobID)
	if err != nil {
		return nil, err
	}
	prefix := r.resultsPrefix(c.JobID) + "outputs/" + task + "/"
	if arts, ok := r.collected(kept, prefix, c); ok {
		return arts, nil
	}
	r.waitEnded(ctx, task)
	if err := r.leading(ctx); err != nil {
		return nil, err
	}
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	pr, pw := io.Pipe()
	defer func() { _ = pr.Close() }()
	got := make(chan error, 1)
	go func() {
		_, err := r.Store.Download(rctx, r.JobPrefix(task)+stageOutputs, pw, r.maxOutput())
		if errors.Is(err, rootdomain.ErrStagingNotFound) {
			_ = pw.CloseWithError(io.EOF)
		} else {
			_ = pw.CloseWithError(err)
		}
		got <- err
	}()
	files, err := r.storeEntries(ctx, pr, prefix, c)
	// The tar ends before the stream does: the rest is read so that a short download shows.
	if err == nil {
		if _, cerr := io.Copy(io.Discard, pr); cerr != nil {
			err = reasonErr(ReasonCloudStaging, fmt.Errorf("download outputs: %w", cerr))
		}
	}
	_ = pr.Close()
	cancel()
	derr := <-got
	if errors.Is(derr, rootdomain.ErrStagingNotFound) {
		files, err = map[string]keptFile{}, nil // no outputs
	}
	if err == nil {
		err = matchAll(files, c)
	}
	if err != nil {
		if r.leading(ctx) == nil {
			_ = r.Store.DeletePrefix(context.WithoutCancel(ctx), prefix)
		}
		return nil, err
	}
	var objs []domain.StepObject
	var arts []domain.Artifact
	for name, f := range files {
		o := domain.StepObject{Kind: domain.StepObjectOutput, Name: domain.ArtifactsDir + "/" + name, ObjectKey: r.objectKey(f.key), Size: f.size, SHA256: f.sum}
		objs = append(objs, o)
		if f.matched {
			arts = append(arts, domain.Artifact{Name: name, Bytes: f.size, SHA256: f.sum})
			continue
		}
		if step, span, ok := spanOf(name, c.Steps); ok {
			o.Kind, o.Step, o.Name = domain.StepObjectSpan, step, span
			objs = append(objs, o)
		}
	}
	if err := r.Stored.Steps.AddStepObjects(ctx, c.JobID, objs); err != nil {
		return nil, err
	}
	return arts, nil
}

// keptFile is a file of the outputs that is an object now.
type keptFile struct {
	key, sum string
	size     int64
	matched  bool // by an artifact glob
}

// collected answers from the index when this task's outputs were collected before.
func (r *RemoteRunner) collected(kept []domain.StepObject, prefix string, c domain.CloudCollect) ([]domain.Artifact, bool) {
	var arts []domain.Artifact
	found := false
	for _, o := range kept {
		if o.Kind != domain.StepObjectOutput || !strings.HasPrefix(o.ObjectKey, r.objectKey(prefix)) {
			continue
		}
		found = true
		// the key says which directory of the archive the file came from
		if name := strings.TrimPrefix(o.Name, domain.ArtifactsDir+"/"); strings.HasPrefix(o.ObjectKey, r.objectKey(prefix)+cloudstage.OutWorkspace+"/") {
			arts = append(arts, domain.Artifact{Name: name, Bytes: o.Size, SHA256: o.SHA256})
		}
	}
	return arts, found
}

// storeEntries uploads the files of the archive that are kept: those of its artifacts
// directory, and those of its workspace a glob matches.
func (r *RemoteRunner) storeEntries(ctx context.Context, archive io.Reader, prefix string, c domain.CloudCollect) (map[string]keptFile, error) {
	files := map[string]keptFile{}
	bad := func(err error) (map[string]keptFile, error) { return nil, reasonErr(ReasonCloudStaging, err) }
	// The archive is untrusted: bound what the decoder may allocate.
	zr, err := zstd.NewReader(archive, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(64<<20), zstd.WithDecoderMaxMemory(128<<20))
	if err != nil {
		return bad(err)
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	var total, artifacts int64
	for n := 0; ; n++ {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return files, nil
		}
		if err != nil {
			return bad(fmt.Errorf("read the outputs: %w", err))
		}
		if n >= maxCollectEntries {
			return nil, fmt.Errorf("the outputs are more than %d files", maxCollectEntries)
		}
		name := path.Clean(hdr.Name)
		if hdr.Name == "" || strings.ContainsAny(hdr.Name, "\\\x00") || path.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../") {
			return nil, fmt.Errorf("output %q: bad path", hdr.Name)
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("output %q is not a regular file", name)
		}
		if total += hdr.Size; total > r.maxOutput() {
			return nil, ErrArchiveTooLarge
		}
		dir, rel, _ := strings.Cut(name, "/")
		if rel == "" {
			continue
		}
		f := keptFile{size: hdr.Size}
		switch dir {
		case cloudstage.OutWorkspace:
			if !matches(c.Globs, rel) {
				continue
			}
			if f.matched = true; hdr.Size > c.MaxFile {
				return nil, fmt.Errorf("artifact %s is %d bytes, over the cap of %d", rel, hdr.Size, c.MaxFile)
			}
			if artifacts += hdr.Size; artifacts > c.MaxTotal {
				return nil, fmt.Errorf("the artifacts are over the job's cap of %d bytes", c.MaxTotal)
			}
		case cloudstage.OutArtifacts:
			if files[rel].matched { // the workspace's file of this name is the artifact
				continue
			}
		default:
			continue
		}
		id := sha256.Sum256([]byte(rel))
		f.key = prefix + dir + "/" + hex.EncodeToString(id[:])
		h := sha256.New()
		if err := r.Store.Upload(ctx, f.key, io.TeeReader(io.LimitReader(tr, hdr.Size), h), hdr.Size); err != nil {
			return bad(fmt.Errorf("store output %s: %w", rel, err))
		}
		f.sum = hex.EncodeToString(h.Sum(nil))
		files[rel] = f
	}
}

func matches(globs []string, rel string) bool {
	for _, g := range globs {
		if ok, err := path.Match(path.Clean(g), rel); err == nil && ok {
			return true
		}
	}
	return false
}

// matchAll refuses outputs in which a glob matches nothing, as a local collection does.
func matchAll(files map[string]keptFile, c domain.CloudCollect) error {
	for _, g := range c.Globs {
		found := false
		for name, f := range files {
			found = found || (f.matched && matches([]string{g}, name))
		}
		if !found {
			return fmt.Errorf("artifact glob %s matched no file", g)
		}
	}
	return nil
}

// spanOf says whether the file <step>/spans/<name>.json of the artifacts directory is a span
// of one of the job's steps. The task knows a step by its profile's name ("build"), the job's
// record by that with a number before it ("02-build"): both will do.
func spanOf(name string, steps []string) (step, span string, ok bool) {
	parts := strings.Split(name, "/")
	if len(parts) != 3 || parts[1] != "spans" {
		return "", "", false
	}
	span, ok = strings.CutSuffix(parts[2], ".json")
	if !ok || span == "" {
		return "", "", false
	}
	for _, s := range steps {
		if _, own, _ := strings.Cut(s, "-"); s == parts[0] || own == parts[0] {
			return s, span, true
		}
	}
	return "", "", false
}

// storedRunner is the runner of a cloud runtime kind, which must keep its results in the store.
func (m *Mux) storedRunner(runtime string) (*RemoteRunner, error) {
	r, _, err := m.remoteFor(runtime)
	if err != nil {
		return nil, err
	}
	if r == nil || r.Stored == nil {
		return nil, fmt.Errorf("runtime %q keeps no results in object storage", runtime)
	}
	return r, nil
}

// FetchCloudSource implements domain.CloudResults.
func (m *Mux) FetchCloudSource(ctx context.Context, runtime, jobID, step string, req domain.FetchRequest) (string, domain.CloudSource, error) {
	r, err := m.storedRunner(runtime)
	if err != nil {
		return "", domain.CloudSource{}, err
	}
	return r.fetchSource(ctx, jobID, step, req)
}

// DropCloudSource implements domain.CloudResults.
func (m *Mux) DropCloudSource(ctx context.Context, runtime, jobID string) error {
	r, err := m.storedRunner(runtime)
	if err != nil {
		return err
	}
	if err := r.leading(ctx); err != nil {
		return err
	}
	return r.Store.DeletePrefix(ctx, r.sourcePrefix(jobID))
}

// CollectCloudResults implements domain.CloudResults.
func (m *Mux) CollectCloudResults(ctx context.Context, runtime, task string, c domain.CloudCollect) ([]domain.Artifact, error) {
	r, err := m.storedRunner(runtime)
	if err != nil {
		return nil, err
	}
	return r.collect(ctx, task, c)
}

// NoteCloudJob implements domain.CloudResults.
func (m *Mux) NoteCloudJob(ctx context.Context, runtime, jobID, name, text string) error {
	r, err := m.storedRunner(runtime)
	if err != nil {
		return err
	}
	if err := r.Stored.Steps.StartStepRun(ctx, jobID, name, r.nodeUnit()); err != nil {
		return err
	}
	return r.note(ctx, jobID, name, []byte(text))
}

// Object finds the store that has the object a job's index names, and its key there. It
// refuses an object that is not one of this job's results in this broker's part of the store.
func (m *Mux) Object(jobID, objectKey string) (rootdomain.StagingStore, string, error) {
	runtime, key, ok := strings.Cut(objectKey, "/")
	if !ok || jobID == "" || strings.Contains(jobID, "/") {
		return nil, "", domain.ErrOutputPath
	}
	pool := rootdomain.RuntimeKind(runtime).CloudPool()
	r := m.runner(pool)
	if r == nil {
		return nil, "", fmt.Errorf("cloud pool %q, which has the object, is not brokered here", pool)
	}
	if !strings.HasPrefix(key, r.resultsPrefix(jobID)) {
		return nil, "", domain.ErrOutputPath
	}
	return r.Store, key, nil
}

// archiveIdle is how long a log is not written to before the archiver takes its rest: a
// running step writes, and moves, its log itself.
const archiveIdle = 2 * time.Minute

// RunArchiver moves to objects what ended steps left of their logs in the database (the store
// did not answer then, or the daemon stopped), until ctx ends.
func (m *Mux) RunArchiver(ctx context.Context, every time.Duration) {
	if m.Stored == nil {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		idle := archiveIdle
		if m.Stored.pressed.Load() {
			idle = 0
		}
		m.archiveIdle(ctx, idle)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *Mux) archiveIdle(ctx context.Context, idle time.Duration) {
	logs, err := m.Stored.Steps.PendingStepLogs(ctx, idle, 1000)
	if err != nil {
		return // the database answers at the next round, or the daemon stops
	}
	for _, l := range logs {
		run, err := m.Stored.Steps.StepRun(ctx, l.JobID, l.Step)
		if err != nil {
			continue
		}
		pool, _, _, err := ParseCloudUnit(run.Unit)
		if r := m.runner(pool); err == nil && r != nil {
			if err := r.archiveLog(ctx, l.JobID, l.Step, 1); err != nil && ctx.Err() == nil {
				r.logger().Warn("cloud step log: moving it to object storage failed; trying again", "job", l.JobID, "step", l.Step, "error", err)
			}
		}
	}
}

// EndOrphans ends the provider tasks that no job waits for any more: their job ended while the
// last leader could not tell the provider. Call it once when this daemon starts to lead.
func (m *Mux) EndOrphans(ctx context.Context, ended func(ctx context.Context, jobID string) (runtime string, ok bool)) error {
	if m.Stored == nil {
		return nil
	}
	open, err := m.Stored.Steps.OpenDispatches(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, d := range open {
		runtime, ok := ended(ctx, d.JobID)
		if !ok {
			continue
		}
		r, _, err := m.remoteFor(runtime)
		if err != nil || r == nil {
			continue
		}
		if err := errors.Join(r.Terminate(ctx, d.Step), r.Cleanup(ctx, d.Step)); err != nil {
			errs = append(errs, fmt.Errorf("end task %s: %w", d.Step, err))
		}
	}
	return errors.Join(errs...)
}
