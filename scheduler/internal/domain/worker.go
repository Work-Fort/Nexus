package domain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/labels"
)

// Worker engines: a job's engine may have a second part that runs on another machine, a
// worker (README, "A job on two machines"). The job lives on the machine that serves
// (the head) and holds the main lane of the other one (the peripheral) through a lease:
// a job of its own on the peripheral's queue, whose server is a worker engine and which
// has no steps. The peripheral's daemon starts and stops the worker, health-checks it and
// takes it down when the lease is released or stops being renewed; each daemon only ever
// touches its own machine.

// EngineRoleWorker is the role of an engine that only a peer's lease may start. A job of
// the queue cannot name it.
const EngineRoleWorker = "worker"

// DefaultWorkerFlag is the flag the head's engine takes the worker's address with.
const DefaultWorkerFlag = "--rpc"

// Defaults of the lease (the config's peers.lease block).
const (
	DefaultLeaseTTL      = 2 * time.Minute
	DefaultLeaseBeat     = 30 * time.Second
	DefaultGrantWait     = 6 * time.Hour
	DefaultRetryWindow   = 10 * time.Minute
	DefaultLinkTimeout   = 20 * time.Second
	MinLeaseTTL          = 10 * time.Second
	MaxLeaseTTL          = time.Hour
	leaseHolderMaxLength = 120
)

// Error codes of a job that has a worker.
const (
	// CodeWorkerUnavailable: the peripheral's daemon could not be reached for the whole retry window.
	CodeWorkerUnavailable = "worker_unavailable"
	// CodeWorkerLaneTimeout: the peripheral's main lane was not free in time (grant_wait).
	CodeWorkerLaneTimeout = "worker_lane_timeout"
	// CodeWorkerRefused: the peripheral's daemon refused the lease (the address, the engine or a flag).
	CodeWorkerRefused = "worker_refused"
	// CodeWorkerFailed: the worker did not come up on the peripheral (its engine failed).
	CodeWorkerFailed = "worker_failed"
	// CodeWorkerExited: the worker went away while the job needed it, or its lease ended.
	CodeWorkerExited = "worker_exited"
	// CodeWorkerLink: the worker runs but the head cannot reach it at the link address.
	CodeWorkerLink = "worker_link_down"
	// CodeWorkerNoPeer: the engine names its worker's machine by a selector and no peer matches it.
	CodeWorkerNoPeer = "worker_no_peer"
	// CodeWorkerAmbiguousPeer: the selector matches several peers, and a worker needs exactly one.
	CodeWorkerAmbiguousPeer = "worker_ambiguous_peer"
	// CodeWorkerNotAttached: the head's engine started and answers, but its log says it did not
	// take the worker (the engine's worker.attached_when check failed).
	CodeWorkerNotAttached = "worker_not_attached"
	// CodeLeaseExpired: on the peripheral, the lease was not renewed in time (its head is gone).
	CodeLeaseExpired = "lease_expired"
)

// LeaseSpec is the document of a lease job (the peripheral's side): who holds the lane and
// for how long a silence is tolerated.
type LeaseSpec struct {
	// Holder names the head job: "machine/job".
	Holder string `json:"holder"`
	// TTLS: seconds without a heartbeat after which the lease ends (0: the daemon's default).
	TTLS int `json:"ttl_s,omitempty"`
	// Transitions: how many leases the head's job held before this one (see WorkerRun).
	Transitions int `json:"transitions,omitempty"`
	// Hold: a cluster job's hold: the lease holds every lane of this machine (no build or
	// background job starts while it waits or runs), and it is taken only when none runs (the
	// drain). Its server is a worker engine or "stopped". PreemptBuilds: the running builds of
	// preemptible profiles are paused when it arrives and resumed when it ends.
	Hold            bool `json:"hold,omitempty"`
	PreemptBuilds   bool `json:"preempt_builds,omitempty"`
	EvictContainers bool `json:"evict_containers,omitempty"`
}

var holderRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,48}/[A-Za-z0-9._-]{1,48}$`)

// ValidHolder reports whether s is a lease holder: machine/job.
func ValidHolder(s string) bool { return len(s) <= leaseHolderMaxLength && holderRE.MatchString(s) }

// WorkerSpec is the worker part of a job's server block: the image tag the worker engine
// runs and its flags (checked again by the peripheral against its own allowlist).
type WorkerSpec struct {
	ImageTag string              `json:"image_tag"`
	Flags    map[string]FlagEdit `json:"flags,omitempty"`
}

// WorkerLink is what an engine of the head says about its worker: the peer machine (a name of
// the config's peers.list), the worker engine's name on that machine, the worker's port at the
// peer's link address and the flag the head's engine takes the address with.
type WorkerLink struct {
	Peer string
	// PeerSelector: instead of Peer, a label selector (package labels) that exactly one peer
	// with a link address must match when the lease is asked for.
	PeerSelector string
	Engine       string
	Port         int
	Flag         string
	// Attached: how the head knows its engine took the worker (nil: not checked).
	Attached *AttachCheck
}

// DefaultAttachWithin is how long a positive match of attached_when is waited for.
const DefaultAttachWithin = 30 * time.Second

// AttachCheck is the check that runs after the head's engine is healthy and before the job's
// steps start. An engine such as llama.cpp that cannot reach its worker logs it and goes on alone,
// so the job would pass without the second machine. It looks at both ends:
//
//   - HeadLogNotMatches: a line of the head engine's log of this start that matches fails the
//     check at once (llama.cpp: "Failed to connect to <address>").
//   - WorkerLogMatches: a line of the worker's log (read from the peripheral) that matches must
//     appear after the head engine started, within Within (llama.cpp's worker prints "Accepted
//     client connection" for each connection of a head).
type AttachCheck struct {
	HeadLogNotMatches string
	WorkerLogMatches  string
	WithinS           int
}

// Within is the time the worker's line is waited for.
func (a *AttachCheck) Within() time.Duration {
	if a.WithinS > 0 {
		return time.Duration(a.WithinS) * time.Second
	}
	return DefaultAttachWithin
}

// Validate checks the expressions and the time.
func (a *AttachCheck) Validate() error {
	if a.HeadLogNotMatches == "" && a.WorkerLogMatches == "" {
		return fmt.Errorf("worker.attached_when: give head_log_not_matches, worker_log_matches or both")
	}
	for name, expr := range map[string]string{"head_log_not_matches": a.HeadLogNotMatches, "worker_log_matches": a.WorkerLogMatches} {
		if len(expr) > 500 {
			return fmt.Errorf("worker.attached_when.%s: at most 500 characters", name)
		}
		if _, err := regexp.Compile(expr); err != nil {
			return fmt.Errorf("worker.attached_when.%s: not a regular expression: %v", name, err)
		}
	}
	if a.WithinS < 0 || a.WithinS > 600 {
		return fmt.Errorf("worker.attached_when.within_s: seconds from 1 to 600")
	}
	return nil
}

// HeadFailure returns the first line of the head engine's log that matches HeadLogNotMatches.
func (a *AttachCheck) HeadFailure(log string) (string, bool) {
	if a.HeadLogNotMatches == "" {
		return "", false
	}
	re, err := regexp.Compile(a.HeadLogNotMatches)
	if err != nil {
		return "", false
	}
	for _, l := range strings.Split(log, "\n") {
		if re.MatchString(l) {
			return strings.TrimSpace(l), true
		}
	}
	return "", false
}

// WorkerMatches counts the lines of the worker's log that match WorkerLogMatches.
func (a *AttachCheck) WorkerMatches(log string) int {
	re, err := regexp.Compile(a.WorkerLogMatches)
	if a.WorkerLogMatches == "" || err != nil {
		return 0
	}
	n := 0
	for _, l := range strings.Split(log, "\n") {
		if re.MatchString(l) {
			n++
		}
	}
	return n
}

// FlagName is the flag, with its default.
func (w *WorkerLink) FlagName() string {
	if w.Flag == "" {
		return DefaultWorkerFlag
	}
	return w.Flag
}

// Validate checks a worker link as the configuration gives it.
func (w *WorkerLink) Validate() error {
	switch {
	case w.Peer != "" && w.PeerSelector != "":
		return fmt.Errorf("worker: peer and peer_selector are two ways to name the machine; give one")
	case w.Peer == "" && w.PeerSelector == "":
		return fmt.Errorf("worker.peer: the name of a machine of peers.list (or peer_selector: a label selector such as role=peripheral)")
	case w.PeerSelector != "" && labelsParse(w.PeerSelector) != nil:
		return fmt.Errorf("worker.peer_selector: %w", labelsParse(w.PeerSelector))
	case w.Peer != "" && !ValidID(w.Peer):
		return fmt.Errorf("worker.peer: the name of a machine of peers.list")
	case !ValidEngineName(w.Engine):
		return fmt.Errorf("worker.engine: the name of the worker engine on that machine")
	case w.Port < 1 || w.Port > 65535:
		return fmt.Errorf("worker.port: a port from 1 to 65535")
	case !ValidEngineFlagName(w.FlagName()):
		return fmt.Errorf("worker.flag: a flag such as --rpc")
	}
	if w.Attached != nil {
		return w.Attached.Validate()
	}
	return nil
}

func labelsParse(text string) error {
	_, err := labels.Parse(text)
	return err
}

// PeerTarget names the machine for a message: the peer, or the selector that picks it.
func (w *WorkerLink) PeerTarget() string {
	if w.PeerSelector != "" {
		return "the peer that matches " + w.PeerSelector
	}
	return w.Peer
}

// PeerLabels is a peer of the configuration with the labels it has: those of peers.list laid
// under the peer's own machine.labels when it answered.
type PeerLabels struct {
	Name   string
	Labels map[string]string
}

// ResolvePeer picks the one peer whose labels match the selector. Otherwise it gives the job
// error code, CodeWorkerNoPeer for none and CodeWorkerAmbiguousPeer for several, and a detail
// that says which peers there are.
func ResolvePeer(selector string, peers []PeerLabels) (peer, code, detail string) {
	sel, err := labels.Parse(selector)
	if err != nil {
		return "", CodeWorkerNoPeer, err.Error()
	}
	var hit []string
	var have []string
	for _, p := range peers {
		have = append(have, p.Name+" ["+labels.Set(p.Labels).String()+"]")
		if sel.Matches(labels.Set(p.Labels)) {
			hit = append(hit, p.Name)
		}
	}
	switch len(hit) {
	case 1:
		return hit[0], "", ""
	case 0:
		list := strings.Join(have, ", ")
		if list == "" {
			list = "no peer has a link address"
		}
		return "", CodeWorkerNoPeer, fmt.Sprintf("no peer matches %q (peers: %s); a peer that does not answer has only the labels of peers.list", selector, list)
	}
	return "", CodeWorkerAmbiguousPeer, fmt.Sprintf("%q matches %d peers (%s); a worker needs exactly one: narrow the selector", selector, len(hit), strings.Join(hit, ", "))
}

// Address is the worker's address for the head's engine, host:port.
func (w *WorkerLink) Address(link string) string { return link + ":" + strconv.Itoa(w.Port) }

// IsWorker reports whether the engine only a peer's lease may start.
func (e *EngineSettings) IsWorker() bool { return e != nil && e.Role == EngineRoleWorker }

// WorkerPort is the port a worker engine's health is asked at: health_port, else the container port.
func (e *EngineSettings) WorkerPort() int {
	if e.HealthPort > 0 {
		return e.HealthPort
	}
	return e.ContainerPort
}

// Worker run states (WorkerRun.State).
const (
	WorkerWaiting  = "waiting"  // the lease is asked for, not granted yet
	WorkerGranted  = "granted"  // the peripheral holds the lane for the job and the worker answers
	WorkerReleased = "released" // the lease is released and the worker is down
	WorkerFailed   = "failed"   // the lease ended with an error; see Error
)

// WorkerRun is what a job records of its worker: the lease on the peripheral and what became
// of it. It is on the run record of the head's job.
type WorkerRun struct {
	Peer string `json:"peer"`
	// Lease is the id of the lease job on the peripheral, Holder what it was told.
	Lease  string `json:"lease"`
	Holder string `json:"holder"`
	State  string `json:"state"`
	// Transitions counts how many times the job took a new lease after the first (a pause that
	// yielded the server released the lease; the resume took another).
	Transitions int `json:"transitions,omitempty"`
	// Address is where the engine reached the worker.
	Address     string     `json:"address,omitempty"`
	RequestedAt *time.Time `json:"requested_at,omitempty"`
	// AcquiredAt: when the lease was granted (the worker answers). RenewedAt: the last heartbeat
	// the peripheral answered. DurationS: the seconds of silence it tolerates (the time-to-live).
	AcquiredAt *time.Time `json:"acquired_at,omitempty"`
	ReleasedAt *time.Time `json:"released_at,omitempty"`
	RenewedAt  *time.Time `json:"renewed_at,omitempty"`
	DurationS  int        `json:"duration_s,omitempty"`
	// Unreachable: since when the peripheral's daemon has not answered (nil while it does).
	Unreachable *time.Time `json:"unreachable,omitempty"`
	// Position says where the lease waits on the peripheral, in words, while it does.
	Position string `json:"position,omitempty"`
	// Error is a code of this list (CodeWorker...) or the peripheral's own code; Detail says more.
	Error  string `json:"error,omitempty"`
	Detail string `json:"detail,omitempty"`
	// Final is the peripheral's record of the lease job: its state, how the worker's
	// container ended and the lines of the worker's journal (counts), once it is final.
	Final *WorkerFinal `json:"final,omitempty"`
}

// WorkerBrief is the short form of a lease for listings: who, where it stands, and how it
// ended when it did.
type WorkerBrief struct {
	Peer     string `json:"peer"`
	Lease    string `json:"lease,omitempty"`
	State    string `json:"state"`
	Position string `json:"position,omitempty"`
	Error    string `json:"error,omitempty"`
}

// Brief is the short form of the record, nil for none.
func (w *WorkerRun) Brief() *WorkerBrief {
	if w == nil {
		return nil
	}
	return &WorkerBrief{Peer: w.Peer, Lease: w.Lease, State: w.State, Position: w.Position, Error: w.Error}
}

// LeaseNow is the lease that holds this machine's main lane now (the queue's current job).
type LeaseNow struct {
	Job    string `json:"job"`
	Holder string `json:"holder"`
	// State is the lease job's state ("installing" while the worker starts, "running" after);
	// Up: the worker answered at the last look.
	State string     `json:"state"`
	Up    bool       `json:"up"`
	Since *time.Time `json:"since,omitempty"`
	// RenewedAt, DurationS and Transitions are the lease's, as LeaseStatus has them.
	RenewedAt   *time.Time `json:"renewed_at,omitempty"`
	DurationS   int        `json:"duration_s"`
	Transitions int        `json:"transitions"`
}

// WorkerFinal is the peripheral's account of a lease that ended.
type WorkerFinal struct {
	State      string `json:"state"`
	Error      string `json:"error,omitempty"`
	EngineStop string `json:"engine_stop,omitempty"`
	// Container is the worker's container; JournalLines the lines of its journal the
	// peripheral saved for the window (0: none); JournalSaved says whether it did.
	Container    string   `json:"container,omitempty"`
	JournalLines int      `json:"journal_lines,omitempty"`
	JournalSaved bool     `json:"journal_saved,omitempty"`
	HeldSeconds  float64  `json:"held_seconds,omitempty"`
	EnergyWh     *float64 `json:"energy_wh,omitempty"`
	EnergyNote   string   `json:"energy_note,omitempty"`
}

// LeaseStatus is what the peripheral's daemon says of a lease (GET /v1/worker/leases/ID).
type LeaseStatus struct {
	ID    string `json:"id"`
	State string `json:"state"`
	// Holder is the head's machine and job, "machine/job". AcquiredAt: when the lease took the
	// peripheral's lane (nil while it waits); RenewedAt: its last heartbeat (or the request);
	// DurationS: the seconds without a heartbeat after which it ends (the time-to-live);
	// Transitions: how many leases the holder's job held before this one. They are the fields of a
	// Kubernetes Lease (holderIdentity, acquireTime, renewTime, leaseDurationSeconds,
	// leaseTransitions) under plain names.
	Holder      string     `json:"holder"`
	AcquiredAt  *time.Time `json:"acquired_at,omitempty"`
	RenewedAt   *time.Time `json:"renewed_at,omitempty"`
	DurationS   int        `json:"duration_s"`
	Transitions int        `json:"transitions"`
	Error       string     `json:"error,omitempty"`
	// Detail says more about an error.
	Detail string `json:"detail,omitempty"`
	// Waiting says where a pending lease stands: "after the current job", or the reason it waits.
	Waiting string `json:"waiting,omitempty"`
	// WorkerUp: the worker answered its health at the last look.
	WorkerUp bool `json:"worker_up"`
	// Evicted: a cluster job's hold, what it evicted of the member's workspaces.
	Evicted string `json:"evicted,omitempty"`
	// Final is set once the lease job is over.
	Final *WorkerFinal `json:"final,omitempty"`
}

// Ended reports whether the lease job is over.
func (s LeaseStatus) Ended() bool { return s.Final != nil }

// Errors of the peer port.
var (
	// ErrPeerUnreachable: the peer's daemon did not answer (network, or a server error).
	ErrPeerUnreachable = errors.New("the peer's daemon is not reachable")
	// ErrPeerRefused: the peer's daemon answered that it will not do it.
	ErrPeerRefused = errors.New("the peer's daemon refused")
)

// PeerRefusal is the wrapped form of ErrPeerRefused: the status and the daemon's words.
type PeerRefusal struct {
	Status  int
	Message string
}

func (e *PeerRefusal) Error() string {
	return "the peer's daemon refused (" + strconv.Itoa(e.Status) + "): " + e.Message
}
func (e *PeerRefusal) Unwrap() error { return ErrPeerRefused }

// WorkerPeers is the head's side of the lease: calls to the peripheral's daemon over the
// control path (the peer's own url). A peer is a name of the config's peers.list.
type WorkerPeers interface {
	// RequestLease asks for the lease (the document of a lease job). The peripheral queues it.
	RequestLease(ctx context.Context, peer string, doc json.RawMessage) (LeaseStatus, error)
	// Lease reads a lease's status; ErrNotFound when the peer has no such lease.
	Lease(ctx context.Context, peer, id string) (LeaseStatus, error)
	// Heartbeat renews the lease and answers its status.
	Heartbeat(ctx context.Context, peer, id string) (LeaseStatus, error)
	// Release ends the lease: the peripheral takes the worker down. A lease that is over is not an error.
	Release(ctx context.Context, peer, id string) error
	// Journal reads the worker's journal the peripheral saved for the lease (at most about a
	// megabyte, the end of it); ErrNotFound when it saved none.
	Journal(ctx context.Context, peer, id string) (string, error)
	// Known reports whether the name is a peer of the configuration.
	Known(peer string) bool
	// Labels reads the peer's own machine.labels from its queue; an error when it does not answer.
	Labels(ctx context.Context, peer string) (map[string]string, error)
}

// NetProbe looks at a network address from this machine: whether a TCP connection opens, or
// an HTTP path answers 200. It never sends anything else.
type NetProbe interface {
	TCPOpen(ctx context.Context, hostPort string) bool
	HTTPOK(ctx context.Context, url string) bool
}

// parseLease reads the lease block of a job document.
func parseLease(raw json.RawMessage) (*LeaseSpec, []string) {
	var doc map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) != nil || doc == nil {
		return nil, []string{"lease: an object with holder and ttl_s"}
	}
	var errs []string
	l := &LeaseSpec{}
	for k, v := range doc {
		switch k {
		case "holder":
			if json.Unmarshal(v, &l.Holder) != nil || !ValidHolder(l.Holder) {
				errs = append(errs, "lease.holder: machine/job (letters, digits, '.', '_', '-')")
			}
		case "transitions":
			n, ok := strictInt(v)
			if !ok || n < 0 || n > 1000 {
				errs = append(errs, "lease.transitions: a number from 0 to 1000")
			}
			l.Transitions = n
		case "hold", "preempt_builds", "evict_containers":
			s := string(bytes.TrimSpace(v))
			if s != "true" && s != "false" {
				errs = append(errs, "lease."+k+": true or false")
			}
			switch k {
			case "hold":
				l.Hold = s == "true"
			case "preempt_builds":
				l.PreemptBuilds = s == "true"
			case "evict_containers":
				l.EvictContainers = s == "true"
			}
		case "ttl_s":
			n, ok := strictInt(v)
			if !ok || n < int(MinLeaseTTL/time.Second) || n > int(MaxLeaseTTL/time.Second) {
				errs = append(errs, fmt.Sprintf("lease.ttl_s: seconds from %d to %d", int(MinLeaseTTL/time.Second), int(MaxLeaseTTL/time.Second)))
			}
			l.TTLS = n
		default:
			errs = append(errs, "lease: unknown key (allowed: holder, ttl_s, transitions, hold, preempt_builds)")
		}
	}
	if doc["holder"] == nil {
		errs = append(errs, "lease.holder: required")
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return l, nil
}

// parseWorkerBlock reads the worker part of an engine's server block. With a nil set only the
// syntax rules apply; the peripheral checks the flags against its own allowlist.
func parseWorkerBlock(raw json.RawMessage, set *EngineSettings) (*WorkerSpec, []string) {
	var doc map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) != nil || doc == nil {
		return nil, []string{"server.worker: an object with image_tag and flags"}
	}
	var errs []string
	w := &WorkerSpec{}
	for k := range doc {
		if k != "image_tag" && k != "flags" {
			errs = append(errs, "server.worker: unknown key (allowed: image_tag, flags)")
		}
	}
	if json.Unmarshal(doc["image_tag"], &w.ImageTag) != nil || !engineTagRE.MatchString(w.ImageTag) {
		errs = append(errs, "server.worker.image_tag: required (letters, digits, '.', '_', '-', at most 64), the tag of the worker's image on the peer")
	}
	if v, ok := doc["flags"]; ok {
		var flags map[string]json.RawMessage
		if json.Unmarshal(v, &flags) != nil || flags == nil || len(flags) > 40 {
			errs = append(errs, "server.worker.flags: a map of flag to value (at most 40)")
		}
		w.Flags = map[string]FlagEdit{}
		for _, name := range sortedKeys(flags) {
			edit, problem := parseEngineFlag(name, flags[name], nil)
			if problem != "" {
				errs = append(errs, strings.Replace(problem, "server.flags", "server.worker.flags", 1))
				continue
			}
			w.Flags[name] = edit
		}
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return w, nil
}

// LeaseDoc builds the document of the lease job a head asks its peer for: the worker engine of
// the link with the job's worker block, no steps.
func LeaseDoc(link *WorkerLink, w *WorkerSpec, leaseID, owner, holder string, ttlS, transitions int, topic string) ([]byte, error) {
	server := map[string]any{"engine": link.Engine, "image_tag": w.ImageTag}
	if len(w.Flags) > 0 {
		server["flags"] = w.Flags
	}
	lease := map[string]any{"holder": holder}
	if ttlS > 0 {
		lease["ttl_s"] = ttlS
	}
	if transitions > 0 {
		lease["transitions"] = transitions
	}
	doc := map[string]any{"id": leaseID, "owner": owner, "server": server, "steps": []any{}, "lease": lease}
	if topic != "" {
		doc["notify"] = map[string]any{"topic": topic, "spans": false}
	}
	return json.Marshal(doc)
}

// leaseRules checks how a job's lease and its server block go together: a lease names a
// worker engine and nothing else does, and a worker engine is for a lease only.
func leaseRules(job *JobSpec, background, hasServer bool, p *Policy) []string {
	var errs []string
	set := p.Engine(job.Server.Engine)
	switch {
	case job.Lease != nil && background:
		errs = append(errs, "lease: a lease holds the main lane")
	case job.Lease != nil && job.Lease.Hold && hasServer && job.Server.Stopped && job.Server.Engine == "":
		// a cluster job's hold without a worker: the model server is stopped while it holds
	case job.Lease != nil && (!hasServer || set == nil || !set.IsWorker()):
		errs = append(errs, "lease: the server must name a worker engine of this machine (role worker)")
	case job.Lease == nil && set.IsWorker():
		errs = append(errs, "server.engine: "+job.Server.Engine+" is a worker engine: only a peer's lease starts it")
	}
	if job.Lease != nil && job.Lease.Hold && p.Cluster == nil {
		errs = append(errs, "lease.hold: this machine is in no cluster (it has no cluster block)")
	}
	if job.Lease != nil && job.Server.Worker != nil {
		errs = append(errs, "server.worker: a worker has no worker of its own")
	}
	return errs
}
