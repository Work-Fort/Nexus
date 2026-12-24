// SPDX-License-Identifier: Apache-2.0
package app

import (
	"sync"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// VM lifecycle event types.
const (
	VMEventExited = "exited" // the main process exited
	VMEventReaped = "reaped" // the reaper deleted the VM

	VMEventUnhealthy     = "unhealthy"      // the health check reached a threshold
	VMEventHealthy       = "healthy"        // the health check passed, for the first time since a start or again
	VMEventHealthError   = "health_error"   // the health check could not be carried out
	VMEventHealthRestart = "health_restart" // the VM is being restarted because it is unhealthy
	VMEventGaveUp        = "gave_up"        // the VM is no longer restarted automatically
)

// Reap reasons carried by reaped events.
const (
	ReapReasonIdleTimeout = "idle_timeout"
	ReapReasonMaxDuration = "max_duration"
	ReapReasonStoppedTTL  = "stopped_ttl"
)

// Reasons carried by gave_up events.
const (
	GaveUpReasonHealth = "health" // still unhealthy after health_check.max_restarts
	GaveUpReasonExits  = "exits"  // the main process kept exiting; see restart_max_tries
)

// VMEvent is a VM lifecycle event published on GET /v1/vms/events (as a
// workfort.nexus.v1.VmEvent).
type VMEvent struct {
	Type     string `json:"type"`
	VMID     string `json:"vm_id"`
	VMName   string `json:"vm_name"`
	NodeID   string `json:"node_id"`
	Owner    string `json:"owner"`
	RunsAs   string `json:"runs_as,omitempty"`
	State    string `json:"state,omitempty"` // the VM's state when the event was published
	ExitCode *int   `json:"exit_code,omitempty"`
	Reason   string `json:"reason"`
	// ExitDetail is diagnostic detail on the reason of an exited event.
	ExitDetail string `json:"exit_detail,omitempty"`
	Timestamp  string `json:"timestamp"`
	// DrainDeadline is set while a stop is in progress (see domain.VM).
	DrainDeadline *time.Time `json:"drain_deadline,omitempty"`
	Tags          []string   `json:"tags,omitempty"`
	// Labels are the VM's labels, with the labels Nexus sets, such as
	// nexus.secrets=missing on secrets_missing events.
	Labels map[string]string `json:"labels,omitempty"`
	// ProjectID and Endpoints are the VM's, as on GET /v1/vms/{id}.
	ProjectID string              `json:"project_id,omitempty"`
	Endpoints []domain.VMEndpoint `json:"endpoints,omitempty"`
}

// vmEventBufferSize is each subscriber's queue. A subscriber that falls this
// far behind loses events rather than slowing the publisher.
const vmEventBufferSize = 256

type eventBroker struct {
	mu   sync.Mutex
	next int
	subs map[int]chan VMEvent
}

// SubscribeEvents returns a channel of VM lifecycle events and a function
// that ends the subscription and closes the channel. Publishing never
// blocks: a subscriber whose buffer is full misses events.
func (s *VMService) SubscribeEvents() (<-chan VMEvent, func()) {
	b := &s.events
	ch := make(chan VMEvent, vmEventBufferSize)
	b.mu.Lock()
	if b.subs == nil {
		b.subs = make(map[int]chan VMEvent)
	}
	id := b.next
	b.next++
	b.subs[id] = ch
	b.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			b.mu.Lock()
			delete(b.subs, id)
			b.mu.Unlock()
			close(ch)
		})
	}
}

func (s *VMService) publishEvent(ev VMEvent) {
	b := &s.events
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, ch := range b.subs {
		select {
		case ch <- ev:
		default:
			log.Debug("vm event dropped for slow subscriber", "type", ev.Type, "vm", ev.VMID)
		}
	}
}

func (s *VMService) vmEvent(typ string, vm *domain.VM, exitCode *int, reason string, at time.Time) VMEvent {
	nodeID := vm.NodeID
	if nodeID == "" {
		nodeID = s.nodeID()
	}
	var code *int
	if exitCode != nil {
		c := *exitCode
		code = &c
	}
	var drain *time.Time
	if vm.DrainDeadline != nil {
		d := vm.DrainDeadline.UTC()
		drain = &d
	}
	var tags []string
	if len(vm.Tags) > 0 {
		tags = append([]string(nil), vm.Tags...)
	}
	return VMEvent{
		Type:          typ,
		VMID:          vm.ID,
		VMName:        vm.Name,
		NodeID:        nodeID,
		Owner:         vm.Owner,
		RunsAs:        vm.RunsAs,
		State:         string(vm.State),
		ExitCode:      code,
		Reason:        reason,
		Timestamp:     at.UTC().Format(time.RFC3339),
		DrainDeadline: drain,
		Tags:          tags,
		Labels:        vm.AllLabels(),
		ProjectID:     vm.ProjectID,
		Endpoints:     s.withEndpointAddresses(vm.ID, vm.Endpoints),
	}
}
