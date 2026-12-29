package service

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// OutputsConfig is outputs.* of the configuration. Serve is the master switch; nothing in
// this file reads a byte of a job's output while it is off.
type OutputsConfig struct {
	Serve        bool
	MaxReadBytes int64         // the cap of one read (default 1 MiB)
	MaxTailLines int           // the cap of a tail (default 2000)
	MaxFollowers int           // followers of a log at once (default 4)
	FollowIdle   time.Duration // a follower of a log that does not grow is ended after this (default 60 s)
	// FollowPoll is how often a follower looks at the log (500 ms when 0).
	FollowPoll time.Duration
}

func (c OutputsConfig) maxBytes() int64 {
	if c.MaxReadBytes <= 0 {
		return 1 << 20
	}
	return c.MaxReadBytes
}

func (c OutputsConfig) maxTail() int {
	if c.MaxTailLines <= 0 {
		return 2000
	}
	return c.MaxTailLines
}

func (c OutputsConfig) maxFollowers() int32 {
	if c.MaxFollowers <= 0 {
		return 4
	}
	return int32(c.MaxFollowers)
}

func (c OutputsConfig) idle() time.Duration {
	if c.FollowIdle <= 0 {
		return time.Minute
	}
	return c.FollowIdle
}

func (c OutputsConfig) poll() time.Duration {
	if c.FollowPoll <= 0 {
		return 500 * time.Millisecond
	}
	return c.FollowPoll
}

// OutputRequest is a read's arguments before the caps are applied. Zero Bytes is the cap.
type OutputRequest struct {
	Tail       int
	Offset     int64
	Bytes      int64
	Raw        bool
	Decompress bool
}

// OutputListing is the answer of a listing: a directory's entries, or the one file named.
type OutputListing struct {
	Path      string               `json:"path"`
	Kind      string               `json:"kind"` // dir or file
	Entry     *domain.OutputEntry  `json:"entry,omitempty"`
	Entries   []domain.OutputEntry `json:"entries"`
	Truncated bool                 `json:"truncated"`
}

// OutputsEnabled reports whether outputs.serve is on and the port is there.
func (s *Service) OutputsEnabled() bool { return s.cfg.Outputs.Serve && s.outputs != nil }

func (s *Service) requireOutputs() error {
	if !s.OutputsEnabled() {
		return domain.ErrOutputsDisabled
	}
	return nil
}

// query applies the caps. A Tail above the cap, and Bytes above it, are cut to it.
func (s *Service) outputQuery(r OutputRequest) (domain.OutputQuery, error) {
	if r.Tail < 0 || r.Offset < 0 || r.Bytes < 0 {
		return domain.OutputQuery{}, domain.ErrOutputQuery
	}
	maxB := s.cfg.Outputs.maxBytes()
	if r.Bytes == 0 || r.Bytes > maxB {
		r.Bytes = maxB
	}
	r.Tail = min(r.Tail, s.cfg.Outputs.maxTail())
	return domain.OutputQuery{TailLines: r.Tail, Offset: r.Offset, MaxBytes: r.Bytes, Raw: r.Raw, Decompress: r.Decompress}, nil
}

// audit writes the daemon's log line of a read: the job, the kind, the path and the byte
// count. Never a byte of the content.
func (s *Service) audit(job, kind, rel string, n int) {
	if s.log != nil {
		s.log.Info("output read", "job", job, "kind", kind, "path", rel, "bytes", n)
	}
}

func (s *Service) auditRefused(job, kind, rel string, err error) {
	if s.log != nil && errors.Is(err, domain.ErrOutputPath) {
		s.log.Warn("output read refused", "job", job, "kind", kind, "path", rel)
	}
}

// StepLogPath finds the step's log, as a path relative to the job's directory. step is a
// step's name, its number from 1, or "last": the step that ran most lately (the running
// one first).
func (s *Service) stepLogPath(ctx context.Context, jobID, step string) (rel string, done bool, err error) {
	job, err := s.store.GetJob(ctx, jobID)
	if err != nil {
		return "", false, err
	}
	if err := s.mayRead(ctx, job); err != nil {
		return "", false, err
	}
	steps := job.Run.Steps
	pick := -1
	for i := range steps {
		if steps[i].Name == step {
			pick = i
		}
	}
	if pick < 0 {
		if n, aerr := strconv.Atoi(step); aerr == nil && n >= 1 && n <= len(steps) && strconv.Itoa(n) == step {
			pick = n - 1
		}
	}
	if pick < 0 && step == "last" {
		for i := range steps {
			if steps[i].Log != "" {
				pick = i
			}
		}
		for i := range steps {
			if steps[i].Outcome == domain.OutcomeRunning {
				pick = i
			}
		}
	}
	if pick < 0 || steps[pick].Log == "" {
		return "", false, domain.ErrNotFound
	}
	rec := steps[pick]
	rel, err = filepath.Rel(filepath.Join(s.cfg.ResultsRoot, jobID), rec.Log)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") || filepath.IsAbs(rel) {
		return "", false, domain.ErrOutputPath
	}
	return filepath.ToSlash(rel), rec.Final() || job.State.Terminal(), nil
}

// StepLog reads part of a step's log.
func (s *Service) StepLog(ctx context.Context, jobID, step string, req OutputRequest) (domain.OutputRead, error) {
	if err := s.requireOutputs(); err != nil {
		return domain.OutputRead{}, err
	}
	q, err := s.outputQuery(req)
	if err != nil {
		return domain.OutputRead{}, err
	}
	rel, _, err := s.stepLogPath(ctx, jobID, step)
	if err != nil {
		s.auditRefused(jobID, "log", step, err)
		return domain.OutputRead{}, err
	}
	res, err := s.outputs.Read(ctx, jobID, rel, q)
	if err != nil {
		s.auditRefused(jobID, "log", rel, err)
		return domain.OutputRead{}, err
	}
	s.audit(jobID, "log", rel, len(res.Data))
	return res, nil
}

// JobFiles lists a directory of a job's results, or says what a file is. An empty rel is
// the job's directory.
func (s *Service) JobFiles(ctx context.Context, jobID, rel string) (*OutputListing, error) {
	if err := s.requireOutputs(); err != nil {
		return nil, err
	}
	if err := s.mayReadID(ctx, jobID); err != nil {
		s.auditRefused(jobID, "list", rel, err)
		return nil, err
	}
	e, err := s.outputs.Stat(ctx, jobID, rel)
	if err != nil {
		s.auditRefused(jobID, "list", rel, err)
		return nil, err
	}
	out := &OutputListing{Path: rel, Kind: e.Kind, Entries: []domain.OutputEntry{}}
	if e.Kind != domain.OutputDir {
		if e.Kind != domain.OutputFile {
			return nil, domain.ErrOutputPath
		}
		out.Entry = &e
		s.audit(jobID, "list", rel, 0)
		return out, nil
	}
	const maxEntries = 2000
	entries, trunc, err := s.outputs.List(ctx, jobID, rel, maxEntries)
	if err != nil {
		s.auditRefused(jobID, "list", rel, err)
		return nil, err
	}
	out.Entries, out.Truncated = entries, trunc
	if out.Entries == nil {
		out.Entries = []domain.OutputEntry{}
	}
	s.audit(jobID, "list", rel, 0)
	return out, nil
}

// JobFile reads part of a file of a job's results.
func (s *Service) JobFile(ctx context.Context, jobID, rel string, req OutputRequest) (domain.OutputRead, error) {
	if err := s.requireOutputs(); err != nil {
		return domain.OutputRead{}, err
	}
	q, err := s.outputQuery(req)
	if err != nil {
		return domain.OutputRead{}, err
	}
	if err := s.mayReadID(ctx, jobID); err != nil {
		s.auditRefused(jobID, "file", rel, err)
		return domain.OutputRead{}, err
	}
	res, err := s.outputs.Read(ctx, jobID, rel, q)
	if err != nil {
		s.auditRefused(jobID, "file", rel, err)
		return domain.OutputRead{}, err
	}
	s.audit(jobID, "file", rel, len(res.Data))
	return res, nil
}

// Follower follows a step's log: Initial is what was there (the tail, or the start), then
// Run sends what is added. It holds one of the follower places until Close.
type Follower struct {
	s       *Service
	job     string
	step    string
	rel     string
	offset  int64
	Initial []byte
	closed  atomic.Bool
	total   int
}

// FollowStepLog starts a follow. tail 0 starts at the beginning of the log. It is refused
// when MaxFollowers followers exist already.
func (s *Service) FollowStepLog(ctx context.Context, jobID, step string, tail int) (*Follower, error) {
	if err := s.requireOutputs(); err != nil {
		return nil, err
	}
	if s.followers.Add(1) > s.cfg.Outputs.maxFollowers() {
		s.followers.Add(-1)
		return nil, domain.ErrTooManyFollowers
	}
	f := &Follower{s: s, job: jobID, step: step}
	res, err := s.StepLog(ctx, jobID, step, OutputRequest{Tail: tail})
	if err != nil {
		f.Close()
		return nil, err
	}
	rel, _, _ := s.stepLogPath(ctx, jobID, step)
	f.rel, f.offset, f.Initial, f.total = rel, res.Next, res.Data, 0
	return f, nil
}

// Close gives the follower's place back; it is safe to call twice.
func (f *Follower) Close() {
	if f.closed.CompareAndSwap(false, true) {
		f.s.followers.Add(-1)
		if f.total > 0 {
			f.s.audit(f.job, "follow", f.rel, f.total)
		}
	}
}

// Run calls send with each new piece of the log until the step has ended and the log is
// read to its end, the log has not grown for the idle time, ctx ends, or send fails. It
// returns nil when the follow ended by itself.
func (f *Follower) Run(ctx context.Context, send func([]byte) error) error {
	s := f.s
	tick := time.NewTicker(s.cfg.Outputs.poll())
	defer tick.Stop()
	lastGrowth := time.Now()
	finished := false
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
		if _, done, err := s.stepLogPath(ctx, f.job, f.step); err == nil {
			finished = done
		}
		for {
			res, err := s.outputs.Read(ctx, f.job, f.rel, domain.OutputQuery{Offset: f.offset, MaxBytes: s.cfg.Outputs.maxBytes()})
			if err != nil {
				return err
			}
			f.offset = res.Next
			if len(res.Data) == 0 {
				break
			}
			lastGrowth = time.Now()
			f.total += len(res.Data)
			if err := send(res.Data); err != nil {
				return err
			}
			if !res.Truncated {
				break
			}
		}
		if finished {
			return nil
		}
		if time.Since(lastGrowth) >= s.cfg.Outputs.idle() {
			return nil
		}
	}
}

// EngineLogResult is the end of a running engine's output.
type EngineLogResult struct {
	Job       string `json:"job"`
	Engine    string `json:"engine"`
	Tail      int    `json:"tail"`
	Text      string `json:"text"`
	Truncated bool   `json:"truncated"` // the byte cap cut the text
}

// EngineLog reads the last lines of the engine's journal for a job whose engine runs now
// (tail 0 means 200). It reads through the machine; a job that is not the one the engine
// runs for is ErrEngineNotRunning.
func (s *Service) EngineLog(ctx context.Context, jobID string, tail int) (*EngineLogResult, error) {
	if err := s.requireOutputs(); err != nil {
		return nil, err
	}
	if tail < 0 {
		return nil, domain.ErrOutputQuery
	}
	if tail == 0 {
		tail = 200
	}
	tail = min(tail, s.cfg.Outputs.maxTail())
	if !domain.ValidID(jobID) {
		return nil, domain.ErrOutputPath
	}
	job, err := s.store.GetJob(ctx, jobID)
	if err != nil {
		return nil, err
	}
	if err := s.mayRead(ctx, job); err != nil {
		return nil, err
	}
	ms, err := loadMachineState(ctx, s.store)
	if err != nil {
		return nil, err
	}
	if ms.EngineJob != jobID || ms.EngineUnit == "" || job.Spec.Server.Engine == "" {
		return nil, domain.ErrEngineNotRunning
	}
	if active, err := s.runner.mach.EngineActive(ctx, ms.EngineUnit); err != nil {
		return nil, err
	} else if !active {
		return nil, domain.ErrEngineNotRunning
	}
	container := ""
	if set := s.policy().Engine(job.Spec.Server.Engine); set != nil {
		container = set.ContainerName(jobID)
	}
	maxB := s.cfg.Outputs.maxBytes()
	raw, err := s.runner.mach.EngineLog(ctx, ms.EngineUnit, container, tail, maxB)
	if err != nil {
		return nil, err
	}
	text := strings.ToValidUTF8(strings.ReplaceAll(string(raw), "\x00", ""), "\uFFFD")
	s.audit(jobID, "engine", ms.EngineUnit, len(raw))
	return &EngineLogResult{Job: jobID, Engine: job.Spec.Server.Engine, Tail: tail, Text: text, Truncated: int64(len(raw)) >= maxB}, nil
}
