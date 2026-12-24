// SPDX-License-Identifier: Apache-2.0
package domain

// VM event types the VM service sends to the webhook subscriptions. The data
// of each is a workfort.nexus.v1.VmEvent. The scheduler's webhook domain lists
// them among the types a subscription can ask for.
const (
	// Hold events: a VM was held, released, paused or resumed.
	EventVMHeld     = "vm.held"
	EventVMReleased = "vm.released"
	EventVMPaused   = "vm.paused"
	EventVMResumed  = "vm.resumed"

	// Lifecycle events: a VM was created, started, stopped, deleted or moved
	// here from another node.
	EventVMCreated = "vm.created"
	EventVMStarted = "vm.started"
	EventVMStopped = "vm.stopped"
	EventVMDeleted = "vm.deleted"
	EventVMMoved   = "vm.moved"
)
