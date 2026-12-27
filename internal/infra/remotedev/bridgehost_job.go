// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// jobBridgeKeyPrefix marks a BridgeHost target key that names a job attempt
// rather than a VM. It holds a NUL byte, which no VM id can contain, so a job
// key can never resolve to (or be confused with) a VM.
const jobBridgeKeyPrefix = "\x00job\x00"

// ErrBridgeJobIsolation refuses a job attempt that has no per-attempt
// network isolation: its bridge would otherwise sit on an address other
// workloads on this node could reach.
var ErrBridgeJobIsolation = errors.New("job attempt has no per-attempt network isolation")

// JobBridgeKey is the BridgeHost target key of job jobID (paired with the
// attempt id as the instance).
func JobBridgeKey(jobID string) string { return jobBridgeKeyPrefix + jobID }

// IsJobBridgeKey reports whether key names a job attempt.
func IsJobBridgeKey(key string) bool { return strings.HasPrefix(key, jobBridgeKeyPrefix) }

// SplitJobBridgeKey returns the job id of a job key.
func SplitJobBridgeKey(key string) (string, bool) {
	if !IsJobBridgeKey(key) {
		return "", false
	}
	return strings.TrimPrefix(key, jobBridgeKeyPrefix), true
}

// BridgeJob is a job attempt being started on this node with its own
// isolated network namespace: IP is the attempt's address inside it,
// Gateway the host side it reaches the bridge on, NetNSPath the namespace.
type BridgeJob struct {
	JobID     string
	AttemptID string
	IP        string
	Gateway   string
	NetNSPath string
	Owner     string
}

// PrepareJob registers a job attempt that is being started on this node, so
// create-time attaches from device nodes can bind its bridges before it
// runs. A bridge for it listens on the attempt's gateway and is reachable
// only from the attempt's IP (per-lease firewall rule); without a network
// namespace, addresses or a firewall it fails closed. The reservation is
// short-lived like PrepareVM's; the returned cancel drops it at once and
// tears down its bridges (failed store, cancel). Interactive hot-lend never
// sees a job attempt, prepared or started.
func (h *BridgeHost) PrepareJob(j BridgeJob, ttl time.Duration) (cancel func(reason string), err error) {
	if j.JobID == "" || j.AttemptID == "" || ttl <= 0 {
		return nil, ErrBridgeValidation
	}
	if j.NetNSPath == "" || j.IP == "" || j.Gateway == "" || h.opts.Firewall == nil {
		return nil, ErrBridgeJobIsolation
	}
	key := JobBridgeKey(j.JobID)
	h.mu.Lock()
	_, running := h.activeJobs[key]
	h.mu.Unlock()
	if running {
		// A new attempt fences the old one.
		h.EndJob(j.JobID, "", "superseded by a newer attempt")
	}
	return h.PrepareVM(BridgeVM{ID: key, InstanceID: j.AttemptID, IP: j.IP, Gateway: j.Gateway, Owner: j.Owner}, ttl)
}

// ActivateJob marks the prepared attempt (jobID, attemptID) as started: its
// committed bridges accept sockets from now on, until EndJob. It reports
// whether the attempt was prepared.
func (h *BridgeHost) ActivateJob(jobID, attemptID string) bool {
	key := JobBridgeKey(jobID)
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.prepared[key]
	if p == nil || p.vm.InstanceID != attemptID || !p.expiresAt.After(h.opts.Now()) {
		return false
	}
	p.timer.Stop()
	delete(h.prepared, key)
	h.activeJobs[key] = p.vm
	return true
}

// EndJob ends attempt attemptID of jobID on this node (every attempt when
// attemptID is empty) on attempt end, cancel or failure, and tears down its
// bridges, telling the device nodes so they end the leases. It is
// idempotent, and never touches another attempt of the job.
func (h *BridgeHost) EndJob(jobID, attemptID, reason string) {
	if jobID == "" {
		return
	}
	key := JobBridgeKey(jobID)
	match := func(inst string) bool { return attemptID == "" || inst == attemptID }
	h.mu.Lock()
	if p := h.prepared[key]; p != nil && match(p.vm.InstanceID) {
		p.timer.Stop()
		delete(h.prepared, key)
	}
	if j, ok := h.activeJobs[key]; ok && match(j.InstanceID) {
		delete(h.activeJobs, key)
	}
	var hit []*hostBridge
	for _, b := range h.bridges {
		if !b.closed && b.spec.VMID == key && match(b.spec.VMInstanceID) {
			hit = append(hit, b)
		}
	}
	h.mu.Unlock()
	for _, b := range hit {
		h.teardown(b, reason, true)
	}
}

// HasJobBridges reports whether attempt attemptID of jobID has a live
// bridge on this node.
func (h *BridgeHost) HasJobBridges(jobID, attemptID string) bool {
	if jobID == "" || attemptID == "" {
		return false
	}
	key := JobBridgeKey(jobID)
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, b := range h.bridges {
		if !b.closed && b.spec.VMID == key && b.spec.VMInstanceID == attemptID {
			return true
		}
	}
	return false
}

// JobAttemptNetwork gives a job attempt its own isolated network namespace:
// ip is the attempt's address inside it, gateway the host side, netNSPath
// the namespace the attempt's containers join. release tears it down.
type JobAttemptNetwork interface {
	AllocateAttempt(ctx context.Context, jobID, attemptID string) (ip, gateway, netNSPath string, release func(), err error)
}

// JobAttemptPreparer implements domain.RemoteDeviceAttemptPreparer on a
// BridgeHost: each attempt gets its own network namespace from Network and
// a short-lived prepared reservation (PrepareJob). Without a Network it
// fails closed.
type JobAttemptPreparer struct {
	Host    *BridgeHost
	Network JobAttemptNetwork
	// TTL bounds how long an attempt stays prepared before it starts.
	TTL time.Duration

	mu    sync.Mutex
	netns map[string]string // job id NUL attempt id -> namespace path
}

// PrepareJobAttempt implements domain.RemoteDeviceAttemptPreparer.
func (p *JobAttemptPreparer) PrepareJobAttempt(ctx context.Context, jobID, attemptID, owner string) (func() bool, func(string), error) {
	if p == nil || p.Host == nil || p.Network == nil {
		return nil, nil, ErrBridgeJobIsolation
	}
	ttl := p.TTL
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	ip, gw, ns, release, err := p.Network.AllocateAttempt(ctx, jobID, attemptID)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrBridgeJobIsolation, err)
	}
	cancel, err := p.Host.PrepareJob(BridgeJob{JobID: jobID, AttemptID: attemptID, IP: ip, Gateway: gw, NetNSPath: ns, Owner: owner}, ttl)
	if err != nil {
		if release != nil {
			release()
		}
		return nil, nil, err
	}
	p.setNetNS(jobID, attemptID, ns)
	var once sync.Once
	end := func(reason string) {
		once.Do(func() {
			p.setNetNS(jobID, attemptID, "")
			cancel(reason)
			p.Host.EndJob(jobID, attemptID, reason)
			if release != nil {
				release()
			}
		})
	}
	return func() bool { return p.Host.ActivateJob(jobID, attemptID) }, end, nil
}

var _ domain.RemoteDeviceAttemptPreparer = (*JobAttemptPreparer)(nil)
