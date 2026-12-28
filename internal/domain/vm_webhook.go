// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"math"
	"time"
)

// VMWebhookEvent is a VM lifecycle or hold event for the webhook subscriptions.
// The webhook adapter encodes it as a workfort.nexus.v1.VmEvent.
type VMWebhookEvent struct {
	Type          string // the event type without its "vm." prefix
	VMID          string
	VMName        string
	NodeID        string
	Owner         string
	RunsAs        string
	State         string
	Reason        string
	At            time.Time
	ExitCode      *int
	DrainDeadline *time.Time
	Tags          []string
	Labels        map[string]string
	ProjectID     string
	Endpoints     []VMEndpoint
	// Hold is set on hold and pause events, nil on lifecycle events.
	Hold *VMHoldEventDetail
}

// VMHoldEventDetail is what a hold or pause event says about the VM's hold.
type VMHoldEventDetail struct {
	Held       bool
	Generation int64
	HoldID     string
	Reason     string
	Principal  string
	Paused     bool
	// Outcome is the release outcome, empty except on releases.
	Outcome string
}

// HoldGeneration32 is a hold generation as the uint32 JSON number of the
// typed VmHold: Nexus stores an int64, so it is clamped to [0, MaxUint32].
func HoldGeneration32(g int64) uint32 {
	switch {
	case g <= 0:
		return 0
	case g > math.MaxUint32:
		return math.MaxUint32
	}
	return uint32(g)
}
