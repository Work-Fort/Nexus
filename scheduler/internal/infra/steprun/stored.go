// SPDX-License-Identifier: Apache-2.0
package steprun

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cloud/credentials"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Stored makes the remote runners of a Mux keep everything in a database and the pools'
// object storage instead of files: the dispatches, the steps' results, their logs and the
// jobs' outputs. All runners of a daemon share one.
type Stored struct {
	Steps  domain.CloudStepStore
	Source domain.SourceArchiver
	// SegmentBytes is how much of a step's log is kept in the database before it moves to
	// an object (default 1 MiB). MaxBacklog bounds what all logs together keep there
	// (default 256 MiB): at the bound no more is read from the provider until some moved.
	SegmentBytes int64
	MaxBacklog   int64
	// MaxSource bounds a packed checkout, which is held in memory until it is uploaded
	// (default 256 MiB); one is packed at a time.
	MaxSource int64

	// pressed: the backlog was at its bound at the last append. Until one fits again every
	// step moves what it has, however little, so a quiet one does not hold up the others.
	pressed atomic.Bool

	mu      sync.Mutex // held from the check of the backlog to the append
	packing chan struct{}
	once    sync.Once
}

func (s *Stored) segmentBytes() int64 {
	if s.SegmentBytes > 0 {
		return s.SegmentBytes
	}
	return 1 << 20
}

// spillAt is how much of a step's log in the database makes it move now.
func (s *Stored) spillAt() int64 {
	if s.pressed.Load() {
		return 1
	}
	return s.segmentBytes()
}

// pageBytes is how much is read from a provider's log before it is stored; one page of the
// provider may be more. It is a part of the backlog, so that a page fits once logs have moved.
func (s *Stored) pageBytes() int64 { return min(maxLogPage, max(s.maxBacklog()/4, 1)) }

func (s *Stored) maxBacklog() int64 {
	if s.MaxBacklog > 0 {
		return s.MaxBacklog
	}
	return 256 << 20
}

func (s *Stored) maxSource() int64 {
	if s.MaxSource > 0 {
		return s.MaxSource
	}
	return 256 << 20
}

// errBacklogFull: the database holds as much log as it may.
var errBacklogFull = errors.New("the step logs in the database are at their bound")

// append adds to a step's log unless that would pass MaxBacklog. Only the leader writes, and
// it does so through here, so the bound holds over all steps.
func (s *Stored) append(ctx context.Context, job, step string, seq int64, data []byte, st domain.StepLogState) (domain.StepLog, error) {
	if len(data) > 0 {
		s.mu.Lock()
		defer s.mu.Unlock()
		n, err := s.Steps.StepLogBacklog(ctx)
		if err != nil {
			return domain.StepLog{}, err
		}
		full := n+int64(len(data)) > s.maxBacklog()
		s.pressed.Store(full)
		if full {
			return domain.StepLog{}, errBacklogFull
		}
	}
	return s.Steps.AppendStepLog(ctx, job, step, seq, data, st)
}

// note appends text to a log that no provider stream feeds.
func (s *Stored) note(ctx context.Context, job, step string, text []byte) error {
	if len(text) == 0 {
		return nil
	}
	l, err := s.Steps.StepLog(ctx, job, step)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return err
	}
	_, err = s.append(ctx, job, step, l.NextSeq, text, l.State)
	return err
}

// stepOf is the job and the step a status or log path names: <root>/<job>/<step><suffix>.
func stepOf(name, suffix string) (job, step string) {
	return path.Base(path.Dir(name)), strings.TrimSuffix(path.Base(name), suffix)
}

const (
	statusSuffix = ".status.json"
	logSuffix    = ".log"
)

// resultsPrefix is where the results of a job are in the pool's store. Unlike JobPrefix it
// outlives the task (task names start with "nexus-", so the two never meet).
func (r *RemoteRunner) resultsPrefix(job string) string {
	p := strings.Trim(r.Prefix, "/")
	if p != "" {
		p += "/"
	}
	return p + r.ClusterID + "/results/" + job + "/"
}

// objectKey is how the database names an object: with the pool that has it.
func (r *RemoteRunner) objectKey(key string) string {
	return string(r.kind()) + "/" + key
}

// leading fails when another daemon leads now. The provider cannot be fenced, so this is
// asked before every call that starts, stops or deletes something there. Without a database
// there is no other daemon.
func (r *RemoteRunner) leading(ctx context.Context) error {
	if r.Stored == nil {
		return nil
	}
	return r.Stored.Steps.CheckLeader(ctx)
}

// stopProvider stops a task, if this daemon still leads.
func (r *RemoteRunner) stopProvider(ctx context.Context, task string, grace time.Duration) error {
	if err := r.leading(ctx); err != nil {
		return err
	}
	return r.Runtime.Stop(ctx, task, grace)
}

// specDigest identifies what a task was asked to run. URLs and the nonce differ at every
// staging and are left out.
func specDigest(c domain.StepCommand) string {
	p := c.Remote
	src := ""
	if p.Source != nil {
		src = p.Source.SHA256
	}
	b, _ := json.Marshal([]any{c.Image, c.Runtime, p.Steps, p.Env, p.ArtifactGlobs, p.MaxFileBytes, p.MaxTotalBytes, p.CPUMilli,
		p.MemoryBytes, p.GPUs, p.DiskBytes, p.Architecture, p.SecretRefs, p.Timeout, src})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// refused says whether the provider answered and took nothing: any other failure of a
// submission may have left a task behind.
func refused(err error) bool {
	for _, e := range []error{rootdomain.ErrForbidden, rootdomain.ErrInsufficientCapacity, rootdomain.ErrValidation, credentials.ErrRefused} {
		if errors.Is(err, e) {
			return true
		}
	}
	var he interface{ HTTPStatusCode() int }
	if errors.As(err, &he) {
		code := he.HTTPStatusCode()
		return code >= 400 && code < 500 && code != 408 && code != 429
	}
	return false
}

// dispatch makes sure the task of the plan exists, exactly once. The intent is in the
// database before the provider is asked; whenever it is not known whether the provider got
// the request (this daemon got no answer, or an earlier one died), the task is looked for
// during AdoptWait before it is asked for again, under the same name.
func (r *RemoteRunner) dispatch(ctx context.Context, c domain.StepCommand) error {
	st, task := r.Stored.Steps, c.Remote.TaskName
	d, created, err := st.RecordDispatch(ctx, domain.CloudDispatch{JobID: c.JobID, Step: task, Attempt: 1, Provider: r.Provider, SpecDigest: specDigest(c)})
	if err != nil {
		return reasonErr(ReasonCloudStaging, err)
	}
	wait := time.Duration(0)
	if !created {
		wait = r.adoptWait()
	}
	if found, err := r.await(ctx, task, wait); err != nil {
		return providerErr(fmt.Errorf("look up task %q: %w", task, err))
	} else if found {
		return r.confirm(ctx, d.TaskKey, task)
	}
	if d.State != domain.DispatchIntended {
		return reasonErr(ReasonCloudLost, fmt.Errorf("task %q was submitted before and is gone", task))
	}
	spec, err := r.stage(ctx, c)
	if err != nil {
		return err
	}
	for try := 1; ; try++ {
		if err := r.leading(ctx); err != nil {
			return err
		}
		_, err := r.Runtime.Run(ctx, spec)
		if err == nil {
			return r.confirm(ctx, d.TaskKey, task)
		}
		err = fmt.Errorf("submit task %q: %w", task, err)
		if ctx.Err() != nil || refused(err) {
			return providerErr(err)
		}
		r.logger().Warn("cloud task: no certain answer to the submission; looking for the task", "task", task, "error", err)
		found, lerr := r.await(ctx, task, r.adoptWait())
		switch {
		case lerr != nil:
			return providerErr(errors.Join(err, lerr))
		case found:
			return r.confirm(ctx, d.TaskKey, task)
		case try == 2:
			return providerErr(err)
		}
	}
}

// await looks for the task until it is found or wait has passed (once when wait is 0). Only
// the provider's answer counts as not found: an error is retried, and returned at the end.
func (r *RemoteRunner) await(ctx context.Context, task string, wait time.Duration) (bool, error) {
	until := r.now().Add(wait)
	for {
		_, found, err := r.lookup(ctx, task)
		if found {
			return true, nil
		}
		if !r.now().Before(until) {
			return false, err
		}
		if serr := r.sleep(ctx, min(r.poll(), max(until.Sub(r.now()), time.Millisecond))); serr != nil {
			return false, serr
		}
	}
}

// confirm records that the provider has the task. It is done even when the start was
// cancelled meanwhile; if it fails for anything but a lost leadership the intent stays open,
// which a later daemon resolves the same way.
func (r *RemoteRunner) confirm(ctx context.Context, key, task string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	ref := task
	if sd, ok := r.Runtime.(rootdomain.StatusDetailer); ok {
		if det, err := sd.StatusDetail(ctx, task); err == nil && det.ProviderID != "" {
			ref = det.ProviderID
		}
	}
	err := r.Stored.Steps.ConfirmDispatch(ctx, key, ref)
	if errors.Is(err, domain.ErrLeadershipLost) {
		return err
	}
	if err != nil {
		r.logger().Warn("cloud task: the submission is not confirmed in the database", "task", task, "error", err)
	}
	return nil
}

// dispatchOf finds the open dispatch of a task; ok is false when there is none.
func (r *RemoteRunner) dispatchOf(ctx context.Context, task string) (d domain.CloudDispatch, ok bool, err error) {
	open, err := r.Stored.Steps.OpenDispatches(ctx)
	if err != nil {
		return d, false, err
	}
	for _, d := range open {
		if d.Step == task {
			return d, true, nil
		}
	}
	return d, false, nil
}

// endDispatch records that nothing is left to do for the task.
func (r *RemoteRunner) endDispatch(ctx context.Context, task, outcome string) error {
	if r.Stored == nil {
		return nil
	}
	d, ok, err := r.dispatchOf(ctx, task)
	if err != nil || !ok {
		return err
	}
	return r.Stored.Steps.EndDispatch(ctx, d.TaskKey, outcome)
}

// attachStored is Attach for a runner without files.
func (r *RemoteRunner) attachStored(ctx context.Context, h domain.StepHandle, task string, index int) (domain.StepProcess, domain.AttachState) {
	job, step := stepOf(h.Status, statusSuffix)
	started := r.now()
	run, err := r.Stored.Steps.StepRun(ctx, job, step)
	switch {
	case err == nil && run.Unit == h.Unit:
		var st Status
		if len(run.Status) > 0 && json.Unmarshal(run.Status, &st) == nil {
			w := &remoteProc{h: h, done: make(chan struct{}), exit: st.Exit, oom: st.OOMKill, reason: st.Reason, detail: st.Error}
			close(w.done)
			return w, domain.StepFinished
		}
		started = run.StartedAt
	case err == nil || errors.Is(err, domain.ErrNotFound):
		return nil, domain.StepUnconfirmed // stored in the job's record, but never started
	default:
		r.logger().Warn("cloud step: its stored state cannot be read", "task", task, "error", err)
	}
	if d, ok, err := r.dispatchOf(ctx, task); err == nil && ok && d.State == domain.DispatchIntended {
		return nil, domain.StepUnconfirmed
	}
	return r.watch(h, task, index, path.Join(path.Dir(h.Status), step+logSuffix), started, true), domain.StepRunning
}

// storeResult keeps the step's result, trying again for a while: without it a restart looks
// at the provider again, which may have forgotten the task by then.
func (p *remoteProc) storeResult(st Status) {
	b, _ := json.Marshal(st)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(p.r.baseCtx()), 30*time.Second)
	defer cancel()
	for delay := 100 * time.Millisecond; ; delay *= 2 {
		err := p.r.Stored.Steps.EndStepRun(ctx, p.job, p.name, p.h.Unit, b)
		if err == nil {
			return
		}
		if errors.Is(err, domain.ErrLeadershipLost) || errors.Is(err, domain.ErrNotFound) || p.r.baseCtx().Err() != nil || delay > 5*time.Second {
			p.r.logger().Warn("cloud step: its result is not stored", "task", p.task, "step", p.step, "error", err)
			return
		}
		select {
		case <-ctx.Done():
		case <-time.After(delay):
		}
	}
}

// maxLogPage bounds Stored.pageBytes.
const maxLogPage = 256 << 10

// errPageFull ends a read of a provider's log: the rest comes with the next one.
var errPageFull = errors.New("log page full")

// pageWriter takes whole writes up to max bytes, and the first one whatever its size. The
// buffer is not embedded: io.WriteString would use its WriteString and pass the limit by.
type pageWriter struct {
	buf bytes.Buffer
	max int64
}

func (w *pageWriter) Write(b []byte) (int, error) {
	if w.buf.Len() > 0 && int64(w.buf.Len()+len(b)) > w.max {
		return 0, errPageFull
	}
	return w.buf.Write(b)
}

// loadLog reads from the database where the step's log stands. It is what the log goes on
// from after a restart, and after any write whose outcome is not known.
func (p *remoteProc) loadLog(ctx context.Context) error {
	l, err := p.r.Stored.Steps.StepLog(ctx, p.job, p.name)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return err
	}
	p.stored, p.loaded = l, true
	p.mu.Lock()
	p.logCur = l.State.Cursor
	p.mu.Unlock()
	p.logRead = l.State.ReadBytes
	p.logs.inStep, p.logs.ended, p.logs.trailing, p.logs.sawMarker = l.State.InStep, l.State.Ended, l.State.Trailing, l.State.SawMarker
	p.logs.partial = l.State.Partial
	return nil
}

// appendLog stores data and the state of the reading together.
func (p *remoteProc) appendLog(ctx context.Context, data []byte, cursor string) error {
	st := domain.StepLogState{Cursor: cursor, ReadBytes: p.logRead, InStep: p.logs.inStep, Ended: p.logs.ended,
		Trailing: p.logs.trailing, SawMarker: p.logs.sawMarker, Partial: p.logs.partial}
	l, err := p.r.Stored.append(ctx, p.job, p.name, p.stored.NextSeq, data, st)
	if err != nil {
		p.loaded = false // the memory may be ahead of the database, or behind it
		return err
	}
	p.stored = l
	p.mu.Lock()
	p.logCur = cursor
	p.mu.Unlock()
	return nil
}

// pumpStored is pumpLogs for a runner without files: page by page from the provider to the
// database, and from there to objects. blocked says that the database is at its bound.
func (p *remoteProc) pumpStored(ctx context.Context, ls rootdomain.LogStreamer, nonce string) {
	for {
		p.blocked = false
		if !p.loaded {
			if err := p.loadLog(ctx); err != nil {
				p.warnLogRead("cloud step log: reading its stored state failed", err)
				return
			}
		}
		p.mu.Lock()
		cur := p.logCur
		p.mu.Unlock()
		raw := pageWriter{max: p.r.Stored.pageBytes()}
		next, err := ls.StreamLogs(ctx, p.task, cur, &raw)
		full := errors.Is(err, errPageFull)
		if err != nil && !full {
			p.warnLogRead("cloud step log: reading the log failed", err)
			return
		}
		p.logs.nonce, p.logs.known, p.logs.step = nonce, true, p.step
		if next == cur && raw.buf.Len() == 0 {
			p.spill(ctx, p.r.Stored.spillAt())
			return
		}
		p.logRead += int64(raw.buf.Len())
		if nonce == "" && raw.buf.Len() > 0 {
			p.logs.sawMarker = true // no markers: any line means the task's main container ran
		}
		err = p.appendLog(ctx, p.logs.filter(raw.buf.Bytes()), next)
		if errors.Is(err, errBacklogFull) {
			p.blocked = true
			p.warnLogRead("cloud step log: paused until logs have moved to object storage", err)
			p.spill(ctx, 1)
			return
		}
		if err != nil {
			p.warnLogRead("cloud step log: storing the log failed", err)
			return
		}
		p.spill(ctx, p.r.Stored.spillAt())
		if !full {
			return
		}
	}
}

// spill moves the step's log to objects while the database has at least atLeast bytes of it.
// What cannot be moved stays in the database and is tried again.
func (p *remoteProc) spill(ctx context.Context, atLeast int64) {
	if p.stored.Bytes-p.stored.SegmentEnd < atLeast {
		return
	}
	if err := p.r.archiveLog(ctx, p.job, p.name, atLeast); err != nil {
		p.warnLogRead("cloud step log: moving it to object storage failed; trying again", err)
	}
	if l, err := p.r.Stored.Steps.StepLog(ctx, p.job, p.name); err == nil {
		p.stored.SegmentEnd = l.SegmentEnd
	}
}

// archiveLog makes immutable segments of a log until less than atLeast bytes of it are left in
// the database. A segment is uploaded, read back and compared before the database points to it
// and drops its chunks, so a crash at any point loses nothing: the key names the content, and
// doing it again writes the same object.
func (r *RemoteRunner) archiveLog(ctx context.Context, job, step string, atLeast int64) error {
	st := r.Stored.Steps
	for {
		l, err := st.StepLog(ctx, job, step)
		if err != nil {
			return err
		}
		if l.Bytes-l.SegmentEnd < max(atLeast, 1) {
			return nil
		}
		read, err := st.ReadStepLog(ctx, job, step, l.SegmentEnd, r.Stored.segmentBytes())
		if err != nil {
			return err
		}
		if len(read.Chunks) == 0 || read.Chunks[0].Start != l.SegmentEnd {
			return domain.ErrStepLogConflict
		}
		var data []byte
		for _, c := range read.Chunks {
			data = append(data, c.Data...)
		}
		sum := sha256.Sum256(data)
		seg := domain.StepLogSegment{Start: l.SegmentEnd, End: l.SegmentEnd + int64(len(data)), SHA256: hex.EncodeToString(sum[:])}
		key := fmt.Sprintf("%slogs/%s/%016d-%016d-%s.log", r.resultsPrefix(job), sanitizeTaskName(step), seg.Start, seg.End, seg.SHA256)
		seg.ObjectKey = r.objectKey(key)
		if err := r.leading(ctx); err != nil {
			return err
		}
		if err := r.Store.Upload(ctx, key, bytes.NewReader(data), int64(len(data))); err != nil {
			return fmt.Errorf("upload a log segment: %w", err)
		}
		h := sha256.New()
		if _, err := r.Store.Download(ctx, key, h, int64(len(data))); err != nil {
			return fmt.Errorf("read a log segment back: %w", err)
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != seg.SHA256 {
			return fmt.Errorf("a log segment reads back as %s, not %s", got, seg.SHA256)
		}
		if err := st.CommitStepLogSegment(ctx, job, step, seg); err != nil {
			return err
		}
	}
}

// flushLog moves the rest of an ended step's log to objects. After a few failures it is left
// to the archiver of the Mux: the bytes are safe in the database.
func (p *remoteProc) flushLog(ctx context.Context) {
	for range 3 {
		p.spill(ctx, 1)
		if p.stored.Bytes == p.stored.SegmentEnd || p.r.sleep(ctx, p.r.poll()) != nil {
			return
		}
	}
}
