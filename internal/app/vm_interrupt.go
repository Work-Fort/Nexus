// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"fmt"
	"math"
	"time"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/charmbracelet/log"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// ErrHeld is returned when something would start or resume a held VM. It
// matches domain.ErrInvalidState too.
var ErrHeld = fmt.Errorf("held: %w", domain.ErrInvalidState)

// errHeld is returned when something would start or resume a held VM.
func errHeld(vm *domain.VM) error {
	return fmt.Errorf("vm %s is held; release the hold first: %w", vm.Name, ErrHeld)
}

func (s *VMService) pauser() (domain.Pauser, error) {
	p, ok := s.runtime.(domain.Pauser)
	if !ok {
		return nil, fmt.Errorf("the runtime cannot pause VMs: %w", domain.ErrValidation)
	}
	return p, nil
}

// PauseVM freezes a running VM's processes in place. The VM keeps its memory
// and state and is reported as paused. Pausing a paused VM does nothing; a
// VM that is not running, or is draining, can't be paused.
func (s *VMService) PauseVM(ctx context.Context, ref string) (*domain.VM, error) {
	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return nil, err
	}
	unlock, err := s.lockVM(ctx, vm.ID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := s.pauseVMLocked(ctx, vm.ID); err != nil {
		return nil, err
	}
	return s.getVisible(ctx, vm.ID)
}

func (s *VMService) pauseVMLocked(ctx context.Context, id string) error {
	vm, err := s.store.Get(ctx, id)
	if err != nil {
		return err
	}
	if vm.State != domain.VMStateRunning {
		return fmt.Errorf("vm is %s, only a running VM can be paused: %w", vm.State, domain.ErrInvalidState)
	}
	if vm.Paused {
		return nil
	}
	if vm.Draining() || s.isStopping(id) {
		return fmt.Errorf("vm is stopping and can't be paused: %w", domain.ErrInvalidState)
	}
	p, err := s.pauser()
	if err != nil {
		return err
	}
	if err := p.Pause(ctx, id); err != nil {
		return fmt.Errorf("%w: pause: %w", domain.ErrRuntimeFailed, err)
	}
	if err := s.store.SetPaused(ctx, id, true); err != nil {
		return fmt.Errorf("store paused: %w", err)
	}
	vm.Paused = true
	s.syncVM(ctx, vm)
	log.Info("vm paused", "id", id, "name", vm.Name, "principal", principalName(ctx))
	s.emitHoldEvent(ctx, WebhookVMPaused, vm, principalName(ctx), "")
	return nil
}

// ResumeVM thaws a paused VM. A held VM is not resumed: its hold has to be
// released first. Resuming a VM that is not paused does nothing.
func (s *VMService) ResumeVM(ctx context.Context, ref string) (*domain.VM, error) {
	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return nil, err
	}
	unlock, err := s.lockVM(ctx, vm.ID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if vm, err = s.store.Get(ctx, vm.ID); err != nil {
		return nil, err
	}
	if !vm.Paused || vm.State != domain.VMStateRunning {
		return s.visible(ctx, vm), nil
	}
	if vm.Held {
		return nil, errHeld(vm)
	}
	if err := s.resumeLocked(ctx, vm); err != nil {
		return nil, err
	}
	return s.visible(ctx, vm), nil
}

// resumeLocked thaws paused vm, with its lock held, and updates vm.
func (s *VMService) resumeLocked(ctx context.Context, vm *domain.VM) error {
	p, err := s.pauser()
	if err != nil {
		return err
	}
	if err := p.Resume(ctx, vm.ID); err != nil {
		return fmt.Errorf("%w: resume: %w", domain.ErrRuntimeFailed, err)
	}
	if err := s.store.SetPaused(ctx, vm.ID, false); err != nil {
		return fmt.Errorf("store paused: %w", err)
	}
	vm.Paused = false
	s.touchActivity(vm.ID)
	s.syncVM(ctx, vm)
	log.Info("vm resumed", "id", vm.ID, "name", vm.Name, "principal", principalName(ctx))
	s.emitHoldEvent(ctx, WebhookVMResumed, vm, principalName(ctx), "")
	return nil
}

// HoldOptions are a hold's caller-supplied identity: an opaque hold id (for
// example the caller's own generation) and a reason. Both are optional.
type HoldOptions struct {
	ID     string
	Reason string
}

// ReleaseOptions say which hold to release and what to do with a paused VM.
type ReleaseOptions struct {
	// Generation must be the VM's current hold generation, unless Force.
	Generation int64
	// Force releases whatever the generation; logged with the principal.
	Force bool
	// Resume thaws a paused VM instead of stopping it, continuing the exact
	// command that was interrupted.
	Resume bool
}

// ErrHoldGeneration is returned when a release names no generation or not the
// VM's current one.
var ErrHoldGeneration = fmt.Errorf("hold generation: %w", domain.ErrInvalidState)

// Release outcomes carried by vm.released events.
const (
	ReleaseOutcomeStopped  = "stopped"  // the paused VM was stopped, then released
	ReleaseOutcomeResumed  = "resumed"  // the paused VM was thawed, then released
	ReleaseOutcomeReleased = "released" // the VM was not paused; only the hold ended
)

// Webhook event types the VM service emits (see SetWebhookEmitter).
const (
	WebhookVMHeld     = "vm.held"
	WebhookVMReleased = "vm.released"
	WebhookVMPaused   = "vm.paused"
	WebhookVMResumed  = "vm.resumed"
	WebhookVMCreated  = "vm.created"
	WebhookVMStarted  = "vm.started"
	WebhookVMStopped  = "vm.stopped"
	WebhookVMDeleted  = "vm.deleted"
	WebhookVMMoved    = "vm.moved"
)

// WebhookEmitter queues an event for the webhook subscriptions.
type WebhookEmitter func(ctx context.Context, typ string, at time.Time, labels map[string]string, payload proto.Message) error

// SetWebhookEmitter makes the service send its VM events through emit: the
// lifecycle events vm.created, vm.started, vm.stopped, vm.deleted and
// vm.moved, and the hold events vm.held, vm.released, vm.paused and
// vm.resumed. Emitting never blocks or fails the VM operation: an error is
// logged. Events can be lost or arrive out of order, so consumers reconcile
// against GET /v1/vms.
func (s *VMService) SetWebhookEmitter(emit WebhookEmitter) {
	s.webhookMu.Lock()
	s.webhookEmit = emit
	s.webhookMu.Unlock()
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

// principalName is who is calling, for logs and events.
func principalName(ctx context.Context) string {
	if p, ok := auth.PrincipalFromContext(ctx); ok && p.Subject != "" {
		return p.Subject
	}
	return "local"
}

// emitHoldEvent sends a VM hold or pause event to the webhook subscriptions
// and the VM event stream. The event carries the typed hold and, for releases,
// the outcome (release_outcome); metadata keeps a copy for older readers.
func (s *VMService) emitHoldEvent(ctx context.Context, typ string, vm *domain.VM, principal, outcome string) {
	at := s.clock.now().UTC()
	state := string(vm.State)
	if vm.Paused && vm.State == domain.VMStateRunning {
		state = string(domain.VMStatePaused)
	}
	short := typ[len("vm."):]
	ev := s.vmEvent(short, vm, nil, vm.HoldReason, at)
	ev.State = state
	s.publishEvent(ev)

	if s.webhookEmitter() == nil {
		return
	}
	meta := map[string]any{
		"hold_generation": float64(vm.HoldGeneration),
		"hold_id":         vm.HoldID,
		"principal":       principal,
		"held":            vm.Held,
		"paused":          vm.Paused,
	}
	if outcome != "" {
		meta["outcome"] = outcome
	}
	md, err := structpb.NewStruct(meta)
	if err != nil {
		log.Warn("vm event metadata", "type", typ, "err", err)
	}
	msg := vmWebhookMessage(ev, vm, at)
	msg.Metadata = md
	msg.Hold = &nexusv1.VmHold{
		Held:       vm.Held,
		Generation: HoldGeneration32(vm.HoldGeneration),
		HoldId:     vm.HoldID,
		Reason:     vm.HoldReason,
		Principal:  principal,
	}
	msg.ReleaseOutcome = outcome
	s.sendWebhook(ctx, typ, at, ev.Labels, msg)
}

// webhookEmitter is the emitter SetWebhookEmitter set, or nil.
func (s *VMService) webhookEmitter() WebhookEmitter {
	s.webhookMu.Lock()
	defer s.webhookMu.Unlock()
	return s.webhookEmit
}

// sendWebhook queues msg for the webhook subscriptions. It never fails the
// caller: an error is logged.
func (s *VMService) sendWebhook(ctx context.Context, typ string, at time.Time, labels map[string]string, msg *nexusv1.VmEvent) {
	emit := s.webhookEmitter()
	if emit == nil {
		return
	}
	// Queued on a context of its own: the caller's may end with its request.
	ectx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := emit(ectx, typ, at, labels, msg); err != nil {
		log.Warn("vm event not queued for webhooks", "type", typ, "vm", msg.GetVmId(), "err", err)
	}
}

// vmWebhookMessage is the typed VmEvent for ev, the stream event of vm.
func vmWebhookMessage(ev VMEvent, vm *domain.VM, at time.Time) *nexusv1.VmEvent {
	msg := &nexusv1.VmEvent{
		Meta:      &commonv1.EventMeta{Source: "nexus", Subject: vm.ID},
		Type:      ev.Type,
		VmId:      vm.ID,
		VmName:    vm.Name,
		NodeId:    ev.NodeID,
		Owner:     vm.Owner,
		RunsAs:    vm.RunsAs,
		State:     ev.State,
		Reason:    ev.Reason,
		Timestamp: timestamppb.New(at),
		Tags:      ev.Tags,
		Labels:    ev.Labels,
		ProjectId: vm.ProjectID,
		Endpoints: VMEndpointsProto(vm.Endpoints),
	}
	if ev.ExitCode != nil {
		c := int32(*ev.ExitCode)
		msg.ExitCode = &c
	}
	if ev.DrainDeadline != nil {
		msg.DrainDeadline = timestamppb.New(*ev.DrainDeadline)
	}
	return msg
}

// emitLifecycleEvent sends a VM lifecycle event (vm.created, vm.started,
// vm.stopped, vm.deleted, vm.moved) to the webhook subscriptions, with the
// VM's labels as the webhook labels, as for hold events. vm is the VM after
// the operation; for vm.deleted, as it was before. It never fails or blocks
// the operation: an error is logged.
func (s *VMService) emitLifecycleEvent(ctx context.Context, typ string, vm *domain.VM) {
	if vm == nil || s.webhookEmitter() == nil {
		return
	}
	at := s.clock.now().UTC()
	ev := s.vmEvent(typ[len("vm."):], vm, vm.LastExitCode, "", at)
	if typ == WebhookVMMoved {
		// Sent from the node that runs the VM now.
		ev.NodeID = s.nodeID()
	}
	s.sendWebhook(ctx, typ, at, ev.Labels, vmWebhookMessage(ev, vm, at))
}

// emitStopped sends vm.stopped for a VM that went from running to stopped,
// however it got there: a stop through the API, its main process exiting on
// its own, a crash, an out-of-memory kill, fencing, a daemon shutdown or a
// delete. Each path calls it once per transition; the crash monitor ignores
// exits of VMs the API is stopping, so a stop is not announced twice.
func (s *VMService) emitStopped(ctx context.Context, vm *domain.VM) {
	s.emitLifecycleEvent(ctx, WebhookVMStopped, vm)
}

// emitStoppedByID is emitStopped for VM id, read from the store.
func (s *VMService) emitStoppedByID(ctx context.Context, id string) {
	if s.webhookEmitter() == nil {
		return
	}
	vm, err := s.store.Get(ctx, id)
	if err != nil {
		log.Debug("vm.stopped: load vm", "id", id, "err", err)
		return
	}
	s.emitStopped(ctx, vm)
}

// HoldVM keeps a VM as it is: until ReleaseVM, nothing starts or resumes it,
// neither its restart policy, a health restart, the reaper nor an API start or
// resume. Stopping and deleting it still work. The hold survives daemon
// restarts. Each new hold increments the VM's hold generation; holding a held
// VM changes nothing and returns the current hold.
func (s *VMService) HoldVM(ctx context.Context, ref string, opts HoldOptions) (*domain.VM, error) {
	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return nil, err
	}
	unlock, err := s.lockVM(ctx, vm.ID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := s.holdLocked(ctx, vm.ID, opts, principalName(ctx)); err != nil {
		return nil, err
	}
	return s.getVisible(ctx, vm.ID)
}

func (s *VMService) holdLocked(ctx context.Context, id string, opts HoldOptions, principal string) error {
	vm, err := s.store.Get(ctx, id)
	if err != nil {
		return err
	}
	if vm.Held {
		return nil
	}
	h := domain.VMHold{Held: true, Generation: vm.HoldGeneration + 1, ID: opts.ID, Reason: opts.Reason, By: principal}
	if err := s.store.SetHold(ctx, id, h); err != nil {
		return fmt.Errorf("store hold: %w", err)
	}
	vm.Held, vm.HoldGeneration, vm.HoldID, vm.HoldReason, vm.HeldBy = true, h.Generation, h.ID, h.Reason, h.By
	s.cancelRestart(id)
	s.syncVM(ctx, vm)
	log.Warn("vm held", "id", id, "name", vm.Name, "generation", h.Generation, "hold_id", h.ID, "reason", h.Reason, "principal", principal)
	s.emitHoldEvent(ctx, WebhookVMHeld, vm, principal, "")
	return nil
}

// ReleaseVM ends a VM's hold. The release must name the hold's current
// generation, unless forced. A paused VM is stopped first, so its next start
// is a fresh launch; with Resume it is thawed instead, continuing the command
// that was interrupted. A VM that is not paused is only released, not
// started. Releasing a VM that is not held does nothing.
func (s *VMService) ReleaseVM(ctx context.Context, ref string, opts ReleaseOptions) (*domain.VM, error) {
	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return nil, err
	}
	principal := principalName(ctx)
	unlock, err := s.lockVM(ctx, vm.ID)
	if err != nil {
		return nil, err
	}
	locked := true
	defer func() {
		if locked {
			unlock()
		}
	}()
	if vm, err = s.store.Get(ctx, vm.ID); err != nil {
		return nil, err
	}
	if !vm.Held {
		return s.visible(ctx, vm), nil
	}
	if !opts.Force && opts.Generation != vm.HoldGeneration {
		return nil, fmt.Errorf("vm %s is held at generation %d, the release named %d: %w", vm.Name, vm.HoldGeneration, opts.Generation, ErrHoldGeneration)
	}
	if opts.Force {
		log.Warn("vm hold released by force", "id", vm.ID, "name", vm.Name, "generation", vm.HoldGeneration, "named", opts.Generation, "principal", principal)
	}
	paused := vm.Paused && vm.State == domain.VMStateRunning
	outcome := ReleaseOutcomeReleased
	if paused && opts.Resume {
		if err := s.resumeLocked(ctx, vm); err != nil {
			return nil, err
		}
		outcome = ReleaseOutcomeResumed
	} else if paused {
		// Stop the frozen VM while still held, so nothing restarts it in
		// between; stopping takes the VM's lock itself.
		unlock()
		locked = false
		if err := s.stopInterrupted(ctx, vm.ID); err != nil {
			return nil, err
		}
		if unlock, err = s.lockVM(ctx, vm.ID); err != nil {
			return nil, err
		}
		locked = true
		outcome = ReleaseOutcomeStopped
	}
	if vm, err = s.store.Get(ctx, vm.ID); err != nil {
		return nil, err
	}
	if !vm.Held || vm.HoldGeneration != opts.Generation && !opts.Force {
		// Released or held anew while it stopped.
		return s.visible(ctx, vm), nil
	}
	h := domain.VMHold{Held: false, Generation: vm.HoldGeneration}
	if err := s.store.SetHold(ctx, vm.ID, h); err != nil {
		return nil, fmt.Errorf("store hold: %w", err)
	}
	released := *vm
	vm.Held, vm.HoldID, vm.HoldReason, vm.HeldBy = false, "", "", ""
	s.syncVM(ctx, vm)
	log.Warn("vm hold released", "id", vm.ID, "name", vm.Name, "generation", vm.HoldGeneration, "outcome", outcome, "principal", principal)
	// The event names the hold that ended.
	released.Held, released.State, released.Paused = false, vm.State, vm.Paused
	s.emitHoldEvent(ctx, WebhookVMReleased, &released, principal, outcome)
	return s.visible(ctx, vm), nil
}

// stopInterrupted stops a paused, held VM: it is thawed only to be killed, so
// the interrupted command does not continue.
func (s *VMService) stopInterrupted(ctx context.Context, id string) error {
	if err := s.StopVMWithOptions(ctx, id, StopVMOptions{Force: true}); err != nil {
		return fmt.Errorf("stop interrupted vm: %w", err)
	}
	return nil
}

// InterruptVM holds a VM and, if it is running, pauses it, in one call: the
// VM is frozen in place and nothing brings it back until its hold is
// released. A draining VM is held but not paused; it is stopping anyway.
func (s *VMService) InterruptVM(ctx context.Context, ref string, opts HoldOptions) (*domain.VM, error) {
	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return nil, err
	}
	unlock, err := s.lockVM(ctx, vm.ID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	principal := principalName(ctx)
	// Hold first, so nothing restarts the VM while it is paused or stopped.
	if err := s.holdLocked(ctx, vm.ID, opts, principal); err != nil {
		return nil, err
	}
	if vm, err = s.store.Get(ctx, vm.ID); err != nil {
		return nil, err
	}
	if vm.State == domain.VMStateRunning && !vm.Draining() && !s.isStopping(vm.ID) {
		if err := s.pauseVMLocked(ctx, vm.ID); err != nil {
			return nil, err
		}
	}
	log.Warn("vm interrupted", "id", vm.ID, "name", vm.Name, "runs_as", vm.RunsAs, "principal", principal)
	return s.getVisible(ctx, vm.ID)
}

func (s *VMService) getVisible(ctx context.Context, id string) (*domain.VM, error) {
	vm, err := s.store.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	return s.visible(ctx, vm), nil
}
