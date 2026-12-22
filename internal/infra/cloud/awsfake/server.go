// SPDX-License-Identifier: Apache-2.0

package awsfake

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"time"
)

// Account is the placeholder account used in every ARN the fake returns.
const Account = "000000000000"

// Job states, as AWS Batch reports them.
const (
	StateSubmitted = "SUBMITTED"
	StatePending   = "PENDING"
	StateRunnable  = "RUNNABLE"
	StateStarting  = "STARTING"
	StateRunning   = "RUNNING"
	StateSucceeded = "SUCCEEDED"
	StateFailed    = "FAILED"
)

// Options configures a Server. The zero value is usable.
type Options struct {
	// Region used in ARNs. Default "us-east-1".
	Region string
	// Clock stamps createdAt/startedAt/stoppedAt and log events. It never
	// drives state changes. Default time.Now.
	Clock func() time.Time
	// LogPageSize caps events per GetLogEvents page when the request has no
	// limit. Default 100.
	LogPageSize int
	// OnSubmit, when set, is called (outside the server lock) after each
	// accepted SubmitJob with a snapshot of the new job.
	OnSubmit func(job FakeJob)
}

// FakeJob is a snapshot of one submitted job.
type FakeJob struct {
	ID            string
	ARN           string
	Name          string
	Queue         string
	Definition    string
	Status        string
	StatusReason  string
	ExitCode      *int
	Reason        string // container.reason
	LogStreamName string // set when the job first reaches RUNNING
	Command       []string
	Environment   map[string]string
	Tags          map[string]string
	Parameters    map[string]string
	CreatedAt     int64 // epoch milliseconds
	StartedAt     int64
	StoppedAt     int64
	// Request is the raw SubmitJob body.
	Request json.RawMessage
}

// TimeLimitAction is one jobStateTimeLimitActions entry of a queue.
type TimeLimitAction struct {
	Reason         string
	State          string // e.g. RUNNABLE
	MaxTimeSeconds int
	Action         string // e.g. CANCEL
}

// Queue configures what DescribeJobQueues answers for one queue.
type Queue struct {
	Name             string
	State            string // ENABLED or DISABLED; default ENABLED
	Status           string // default VALID
	TimeLimitActions []TimeLimitAction
}

type jobDef struct {
	name     string
	revision int
	status   string
	raw      map[string]any
}

type logEvent struct {
	ts      int64
	message string
}

type object struct {
	data         []byte
	contentType  string
	lastModified time.Time
}

// Server is the fake provider. Safe for concurrent use.
type Server struct {
	opts Options
	srv  *httptest.Server

	mu          sync.Mutex
	seq         int
	jobs        map[string]*FakeJob
	order       []string
	submissions int
	defs        map[string][]*jobDef // by name, index = revision-1
	queues      map[string]Queue
	logs        map[string][]logEvent // by stream name
	buckets     map[string]map[string]object
}

// New starts a fake server. Call Close when done.
func New(opts Options) *Server {
	if opts.Region == "" {
		opts.Region = "us-east-1"
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	if opts.LogPageSize <= 0 {
		opts.LogPageSize = 100
	}
	s := &Server{
		opts:    opts,
		jobs:    map[string]*FakeJob{},
		defs:    map[string][]*jobDef{},
		queues:  map[string]Queue{},
		logs:    map[string][]logEvent{},
		buckets: map[string]map[string]object{},
	}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serve))
	return s
}

// URL is the base endpoint for every SDK client (BaseEndpoint).
func (s *Server) URL() string { return s.srv.URL }

// Close stops the server.
func (s *Server) Close() { s.srv.Close() }

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasPrefix(r.Header.Get("X-Amz-Target"), "Logs_20140328."):
		s.serveLogs(w, r)
	case strings.HasPrefix(r.URL.Path, "/v1/"):
		s.serveBatch(w, r)
	default:
		s.serveS3(w, r)
	}
}

func (s *Server) now() int64 { return s.opts.Clock().UnixMilli() }

func (s *Server) arn(kind, name string) string {
	return fmt.Sprintf("arn:aws:batch:%s:%s:%s/%s", s.opts.Region, Account, kind, name)
}

// Jobs returns snapshots of all submitted jobs in submission order.
func (s *Server) Jobs() []FakeJob {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]FakeJob, 0, len(s.order))
	for _, id := range s.order {
		out = append(out, s.jobs[id].clone())
	}
	return out
}

// Submissions counts accepted SubmitJob calls.
func (s *Server) Submissions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.submissions
}

// SetState moves a job to state. On the first move to RUNNING the job gets
// startedAt and container.logStreamName "nexus/main/<jobId>". On a move to
// SUCCEEDED or FAILED it gets stoppedAt. exitCode and reason, when given,
// become container.exitCode and container.reason.
func (s *Server) SetState(jobID, state string, exitCode *int, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[jobID]
	if !ok {
		return fmt.Errorf("awsfake: unknown job %q", jobID)
	}
	j.Status = state
	now := s.now()
	if state == StateRunning && j.LogStreamName == "" {
		j.LogStreamName = "nexus/main/" + j.ID
		j.StartedAt = now
	}
	if state == StateSucceeded || state == StateFailed {
		j.StoppedAt = now
	}
	if exitCode != nil {
		v := *exitCode
		j.ExitCode = &v
	}
	if reason != "" {
		j.Reason = reason
	}
	return nil
}

// AppendLog appends one event to a log stream (any log group).
func (s *Server) AppendLog(stream, line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logs[stream] = append(s.logs[stream], logEvent{ts: s.now(), message: line})
}

// SetQueue configures DescribeJobQueues for q.Name. A DISABLED queue also
// refuses SubmitJob. Unconfigured queues accept submissions and are absent
// from DescribeJobQueues.
func (s *Server) SetQueue(q Queue) {
	if q.State == "" {
		q.State = "ENABLED"
	}
	if q.Status == "" {
		q.Status = "VALID"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queues[q.Name] = q
}

// Object returns a stored S3 object, for assertions.
func (s *Server) Object(bucket, key string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.buckets[bucket][key]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), o.data...), true
}

// Keys lists the keys of a bucket, sorted.
func (s *Server) Keys(bucket string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	keys := make([]string, 0, len(s.buckets[bucket]))
	for k := range s.buckets[bucket] {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (j *FakeJob) clone() FakeJob {
	c := *j
	if j.ExitCode != nil {
		v := *j.ExitCode
		c.ExitCode = &v
	}
	c.Command = append([]string(nil), j.Command...)
	c.Environment = cloneMap(j.Environment)
	c.Tags = cloneMap(j.Tags)
	c.Parameters = cloneMap(j.Parameters)
	c.Request = append(json.RawMessage(nil), j.Request...)
	return c
}

func cloneMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	c := make(map[string]string, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

func writeJSON(w http.ResponseWriter, contentType string, status int, v any) {
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
