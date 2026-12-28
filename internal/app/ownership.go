// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// ClusterOwnership is the cluster's side of VM ownership. The cluster syncer implements it when
// consensus is enabled; without it a node behaves as a standalone one.
type ClusterOwnership interface {
	// ReserveVMName reserves name for vmID, owned by node, with a compare-and-swap in Raft.
	// A name another VM holds is a *domain.ConflictError with check name_exists and that
	// VM's ID; no reachable leader is a domain.ErrUnavailable.
	ReserveVMName(ctx context.Context, vmID, name, node string) error
	// VMOwnership reads the VM's ownership record from the local replica.
	VMOwnership(vmID string) (domain.VMOwnership, bool, error)
	// VMMove reads a move record from the local replica.
	VMMove(moveID string) (domain.VMMove, bool, error)
	// VMMoves reads the moves of a VM, oldest first.
	VMMoves(vmID string) ([]domain.VMMove, error)
	// OwnedVMs returns the VM records the cluster has as owned by node.
	OwnedVMs(node string) ([]domain.VMOwnership, error)
	// DriveIDs returns the IDs of the drive records the cluster has for node.
	DriveIDs(node string) ([]string, error)
	// NetworkIDs returns the IDs of the virtual network records the cluster has for node.
	NetworkIDs(node string) ([]string, error)
	// Connected reports whether a Raft leader is known, so proposals can go through.
	Connected() bool
}

// WithOwnershipStore enables local ownership holds: every start path then needs the VM held.
func WithOwnershipStore(st domain.OwnershipStore) func(*VMService) {
	return func(s *VMService) { s.holds = st }
}

// WithOutboxStore makes cluster record reports durable: they go through a per-node outbox that
// is retried with backoff until the cluster takes them.
func WithOutboxStore(st domain.OutboxStore) func(*VMService) {
	return func(s *VMService) { s.outbox = st }
}

// ownership returns the cluster ownership port, when the cluster syncer provides one.
func (s *VMService) ownership() ClusterOwnership {
	s.syncMu.RLock()
	cs := s.clusterSync
	s.syncMu.RUnlock()
	own, _ := cs.(ClusterOwnership)
	return own
}

// checkHeld refuses to start a VM this node does not hold. The caller holds the VM's lock.
// Without a hold store every VM may start, as before ownership existed.
func (s *VMService) checkHeld(ctx context.Context, id string) error {
	if s.holds == nil {
		return nil
	}
	h, ok, err := s.holds.GetHold(ctx, id)
	if err != nil {
		return fmt.Errorf("read ownership hold: %w", err)
	}
	if ok && h.State == domain.OwnershipHeld {
		return nil
	}
	detail := "this node does not hold the vm"
	switch {
	case ok && h.State == domain.OwnershipFenced:
		detail = "the vm is fenced here: another node owns it"
	case ok:
		detail = fmt.Sprintf("the vm is %s here for move %s", h.State, h.MoveID)
	}
	return &domain.ConflictError{Check: domain.CheckFenced, VMID: id, Detail: detail}
}

// checkDeletable refuses to delete a VM that is part of a move here (releasing or incoming):
// the cluster refuses delete_vm while the move is open, and the local copy would be gone with
// its cluster record and name left behind. The caller holds the VM's lock.
func (s *VMService) checkDeletable(ctx context.Context, id string) error {
	if s.holds == nil {
		return nil
	}
	h, ok, err := s.holds.GetHold(ctx, id)
	if err != nil {
		return fmt.Errorf("read ownership hold: %w", err)
	}
	if ok && (h.State == domain.OwnershipReleasing || h.State == domain.OwnershipIncoming) {
		return &domain.ConflictError{Check: domain.CheckMoveOpen, VMID: id,
			Detail: fmt.Sprintf("the vm is %s here for move %s", h.State, h.MoveID)}
	}
	return nil
}

// holdNewVM writes the held hold, at epoch 1, of a VM that was just created or imported here.
func (s *VMService) holdNewVM(ctx context.Context, id string) error {
	if s.holds == nil {
		return nil
	}
	return s.holds.PutHold(ctx, domain.OwnershipHold{VMID: id, State: domain.OwnershipHeld, Epoch: 1, UpdatedAt: s.clock.now()})
}

// holdNewVMOrUndo writes the held hold of a VM that was just imported or cloned here. When the
// hold can't be written the VM must not stay (nothing could start it, and the boot claim would
// take it later without the cluster knowing), so it and its own drives are deleted and the
// error is returned.
func (s *VMService) holdNewVMOrUndo(ctx context.Context, id string) error {
	err := s.holdNewVM(ctx, id)
	if err == nil {
		return nil
	}
	err = fmt.Errorf("write ownership hold: %w", err)
	ctx = context.WithoutCancel(ctx)
	done := s.markStopping(id)
	defer done()
	unlock, lErr := s.lockVM(ctx, id)
	if lErr != nil {
		log.Warn("remove unheld vm: lock", "id", id, "err", lErr)
		return err
	}
	defer unlock()
	if dErr := s.deleteVMAndDrivesLocked(ctx, id); dErr != nil {
		log.Warn("remove unheld vm", "id", id, "err", dErr)
	}
	return err
}

// ClaimLocalVMs gives every local VM without a hold the held hold at epoch 1; a VM with any
// hold, fenced included, is left as it is. It runs before any
// VM starts at boot, so VMs from before ownership keep working; the cluster records are claimed
// by the resync that follows.
func (s *VMService) ClaimLocalVMs(ctx context.Context) (int, error) {
	if s.holds == nil {
		return 0, nil
	}
	vms, err := s.store.List(ctx, domain.VMFilter{})
	if err != nil {
		return 0, err
	}
	claimed := 0
	for _, vm := range vms {
		if _, ok, err := s.holds.GetHold(ctx, vm.ID); err != nil {
			return claimed, err
		} else if ok {
			continue
		}
		if err := s.holdNewVM(ctx, vm.ID); err != nil {
			return claimed, err
		}
		claimed++
	}
	if claimed > 0 {
		log.Info("claimed local vms", "count", claimed)
	}
	return claimed, nil
}

// reserveVMName reserves the VM's cluster-unique name when the node is in a cluster. The returned
// release undoes the reservation (for a create that fails later). It only removes the record of
// vmID, so it is safe to repeat and when nothing was reserved. A reservation that fails without
// a refusal may still have been applied (a timeout, a lost leader), so it is released here.
func (s *VMService) reserveVMName(ctx context.Context, vmID, name string) (release func(), err error) {
	own := s.ownership()
	if own == nil {
		return func() {}, nil
	}
	release = func() {
		s.syncMu.RLock()
		cs := s.clusterSync
		s.syncMu.RUnlock()
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := cs.DeleteVM(rctx, vmID); err != nil {
			log.Warn("release reserved vm name", "vm", vmID, "name", name, "err", err)
			s.enqueueOutbox(ctx, outboxVMKey+vmID)
		}
	}
	if err := own.ReserveVMName(ctx, vmID, name, s.nodeID()); err != nil {
		if !isConflict(err) { // a refusal reserved nothing
			release()
		}
		return nil, err
	}
	return release, nil
}

// markCreating records that a create of vmID is running, so reconcile leaves its name
// reservation alone however long it takes. The returned func ends it.
func (s *VMService) markCreating(vmID string) (done func()) {
	s.creating.Store(vmID, struct{}{})
	return func() { s.creating.Delete(vmID) }
}

// creatingGrace is how old a name reservation with no local VM must be before reconcile
// releases it.
const creatingGrace = 10 * time.Minute

const (
	outboxVMKey    = "vm:"
	outboxDriveKey = "drive:"
	outboxNetKey   = "net:"
)

// outboxBackoff is the delay after the given number of failed attempts: 1 s doubling to 60 s.
func outboxBackoff(attempts int) time.Duration {
	d := time.Second << min(max(attempts-1, 0), 6)
	return min(d, time.Minute)
}

// enqueueOutbox records that key changed and must be reported to the cluster now; a pending
// entry starts over, without its backoff. It returns false when there is no outbox, so the
// caller reports directly.
func (s *VMService) enqueueOutbox(ctx context.Context, key string) bool {
	if s.outbox == nil {
		return false
	}
	return s.writeOutbox(ctx, key, s.outbox.PutOutbox)
}

// ensureOutbox queues a repair report of key, for a resync or reconcile: nothing changed, so a
// pending entry keeps its attempts and backoff.
func (s *VMService) ensureOutbox(ctx context.Context, key string) {
	if s.outbox != nil {
		s.writeOutbox(ctx, key, s.outbox.EnsureOutbox)
	}
}

func (s *VMService) writeOutbox(ctx context.Context, key string, put func(context.Context, string, time.Time) error) bool {
	if err := put(context.WithoutCancel(ctx), key, s.clock.now()); err != nil {
		log.Warn("cluster outbox write failed", "key", key, "err", err)
		return false
	}
	select {
	case s.outboxKick <- struct{}{}:
	default:
	}
	return true
}

// FlushClusterOutbox reports every outbox entry due at now to the cluster. Each entry reports the
// record as it is now: a VM, drive or network that no longer exists here is reported deleted. An entry the
// cluster refuses (a *ConflictError, such as not_owner after a move) is done; any other failure
// is retried with backoff.
func (s *VMService) FlushClusterOutbox(ctx context.Context, now time.Time) (sent, failed int) {
	if s.outbox == nil {
		return 0, 0
	}
	s.syncMu.RLock()
	cs := s.clusterSync
	nid := s.config.NodeID
	s.syncMu.RUnlock()
	if cs == nil {
		return 0, 0
	}
	entries, err := s.outbox.ListOutbox(ctx)
	if err != nil {
		log.Warn("cluster outbox read failed", "err", err)
		return 0, 0
	}
	for _, e := range entries {
		if e.NextAt.After(now) {
			continue
		}
		err := s.reportOutboxEntry(ctx, cs, nid, e.Key)
		if err == nil || isConflict(err) {
			if err != nil {
				log.Debug("cluster refused outbox entry", "key", e.Key, "err", err)
			}
			if dErr := s.outbox.DeleteOutbox(ctx, e.Key, e.Seq); dErr != nil {
				log.Warn("cluster outbox delete failed", "key", e.Key, "err", dErr)
			}
			sent++
			continue
		}
		failed++
		attempts := e.Attempts + 1
		if dErr := s.outbox.DeferOutbox(ctx, e.Key, e.Seq, attempts, now.Add(outboxBackoff(attempts))); dErr != nil {
			log.Warn("cluster outbox defer failed", "key", e.Key, "err", dErr)
		}
		log.Debug("cluster outbox entry pending", "key", e.Key, "attempts", attempts, "err", err)
	}
	return sent, failed
}

// isConflict reports whether err is a refusal by the cluster (as opposed to a failure to reach it).
func isConflict(err error) bool {
	return errors.Is(err, domain.ErrConflict)
}

func (s *VMService) reportOutboxEntry(ctx context.Context, cs ClusterStateSyncer, nid, key string) error {
	switch {
	case strings.HasPrefix(key, outboxVMKey):
		id := strings.TrimPrefix(key, outboxVMKey)
		vm, err := s.store.Get(ctx, id)
		if errors.Is(err, domain.ErrNotFound) {
			return cs.DeleteVM(ctx, id)
		}
		if err != nil {
			return err
		}
		if held, err := s.heldHere(ctx, id); err != nil {
			return err
		} else if !held {
			return nil // a fenced or moving copy never speaks for the record
		}
		cp := *vm
		if nid != "" {
			cp.NodeID = nid // the VM is here, whatever node ID its row was written with
		}
		return cs.SyncVM(ctx, &cp)
	case strings.HasPrefix(key, outboxDriveKey):
		id := strings.TrimPrefix(key, outboxDriveKey)
		if s.driveStore == nil {
			return cs.DeleteDrive(ctx, id)
		}
		d, err := s.driveStore.GetDrive(ctx, id)
		if errors.Is(err, domain.ErrNotFound) {
			return cs.DeleteDrive(ctx, id)
		}
		if err != nil {
			return err
		}
		cp := *d
		if nid != "" {
			cp.NodeID = nid
		}
		return cs.SyncDrive(ctx, &cp)
	case strings.HasPrefix(key, outboxNetKey):
		id := strings.TrimPrefix(key, outboxNetKey)
		if s.netStore == nil {
			return cs.DeleteNetwork(ctx, id)
		}
		n, err := s.netStore.GetNetwork(ctx, id)
		if errors.Is(err, domain.ErrNotFound) {
			return cs.DeleteNetwork(ctx, id)
		}
		if err != nil {
			return err
		}
		cp := *n
		if nid != "" {
			cp.NodeID = nid
		}
		return cs.SyncNetwork(ctx, &cp)
	}
	return nil // unknown keys are dropped
}

// heldHere reports whether this node holds the VM. Without a hold store (no cluster) every
// local VM is this node's.
func (s *VMService) heldHere(ctx context.Context, id string) (bool, error) {
	if s.holds == nil {
		return true, nil
	}
	h, ok, err := s.holds.GetHold(ctx, id)
	if err != nil {
		return false, fmt.Errorf("read ownership hold: %w", err)
	}
	return ok && h.State == domain.OwnershipHeld, nil
}

// ResyncCluster queues a report of every VM held here, of every local drive and network, and of
// every drive and network record the cluster has for this node, so lost or stale records are
// repaired.
func (s *VMService) ResyncCluster(ctx context.Context) error {
	if s.outbox == nil {
		return nil
	}
	vms, err := s.store.List(ctx, domain.VMFilter{})
	if err != nil {
		return err
	}
	for _, vm := range vms {
		if held, err := s.heldHere(ctx, vm.ID); err != nil || !held {
			continue
		}
		s.ensureOutbox(ctx, outboxVMKey+vm.ID)
	}
	if s.driveStore != nil {
		drives, err := s.driveStore.ListDrives(ctx)
		if err != nil {
			return err
		}
		for _, d := range drives {
			s.ensureOutbox(ctx, outboxDriveKey+d.ID)
		}
	}
	if own := s.ownership(); own != nil {
		ids, err := own.DriveIDs(s.nodeID())
		if err == nil {
			for _, id := range ids {
				s.ensureOutbox(ctx, outboxDriveKey+id)
			}
		}
	}
	if s.netStore != nil {
		nets, err := s.netStore.ListNetworks(ctx)
		if err != nil {
			return err
		}
		for _, n := range nets {
			s.ensureOutbox(ctx, outboxNetKey+n.ID)
		}
	}
	if own := s.ownership(); own != nil {
		ids, err := own.NetworkIDs(s.nodeID())
		if err == nil {
			for _, id := range ids {
				s.ensureOutbox(ctx, outboxNetKey+id)
			}
		}
	}
	return nil
}

// Cluster outbox timing.
const (
	outboxPoll    = 2 * time.Second
	resyncEvery   = 10 * time.Minute
	reconcileWait = 30 * time.Second
)

// StartClusterOutbox runs the outbox until ctx ends: it flushes due entries, and on every
// (re)connection to a leader and every 10 minutes it queues a full resync and reconciles
// ownership.
func (s *VMService) StartClusterOutbox(ctx context.Context) {
	if s.outbox == nil {
		return
	}
	go s.runClusterOutbox(ctx)
}

func (s *VMService) runClusterOutbox(ctx context.Context) {
	t := time.NewTicker(outboxPoll)
	defer t.Stop()
	connected := false
	var nextResync time.Time
	for {
		s.ClusterOutboxStep(ctx, &connected, &nextResync)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.outboxKick:
		}
	}
}

// ClusterOutboxStep is one round of the outbox loop at the service clock's time. connected and
// nextResync carry the loop's state between rounds.
func (s *VMService) ClusterOutboxStep(ctx context.Context, connected *bool, nextResync *time.Time) {
	own := s.ownership()
	now := s.clock.now()
	isUp := own == nil || own.Connected()
	if isUp && (!*connected || !now.Before(*nextResync)) {
		if err := s.ResyncCluster(ctx); err != nil {
			log.Warn("cluster resync failed", "err", err)
		}
		if own != nil {
			rctx, cancel := context.WithTimeout(ctx, reconcileWait)
			if rep, err := s.ReconcileOwnership(rctx, false); err != nil {
				log.Warn("ownership reconcile failed", "err", err)
			} else {
				logReconcile(rep)
			}
			cancel()
		}
		*nextResync = now.Add(resyncEvery)
	}
	*connected = isUp
	if isUp {
		s.FlushClusterOutbox(ctx, now)
	}
}

func logReconcile(rep domain.ReconcileReport) {
	for _, it := range rep.Done {
		log.Info("ownership reconcile", "vm", it.VMID, "name", it.Name, "action", it.Action, "reason", it.Reason)
	}
	for _, it := range rep.Unexplained {
		log.Warn("ownership reconcile: needs the operator", "vm", it.VMID, "name", it.Name, "reason", it.Reason)
	}
}

// ReconcileOwnership compares this node's VMs and holds with the cluster's ownership records and
// acts only on what the cluster explains (section 7.5 of the VM mobility design):
//
//   - a VM another node owns after a committed move from here is deleted, and so is an
//     incoming copy whose move was aborted or is unknown;
//   - a releasing hold whose move was aborted is held again; an incoming one whose move
//     committed to this node becomes held;
//   - a VM another node owns with no move from here to explain it (an operator's force_owner)
//     is stopped and fenced, but kept; it is held again only if the cluster later gives it
//     back to this node at a newer epoch;
//   - a name reservation (a "creating" record) of this node with no local VM and no create
//     running, older than creatingGrace, is released;
//   - anything else it can't explain (a VM held here with no record, a record owned here with
//     no VM) is reported and left alone.
//
// With dryRun it changes nothing and reports what it would do.
func (s *VMService) ReconcileOwnership(ctx context.Context, dryRun bool) (domain.ReconcileReport, error) {
	rep := domain.ReconcileReport{DryRun: dryRun, Done: []domain.ReconcileItem{}, Unexplained: []domain.ReconcileItem{}}
	own := s.ownership()
	if own == nil || s.holds == nil {
		return rep, fmt.Errorf("ownership reconcile needs cluster consensus: %w", domain.ErrUnavailable)
	}
	self := s.nodeID()
	ctx = authorized(ctx)
	vms, err := s.store.List(ctx, domain.VMFilter{})
	if err != nil {
		return rep, err
	}
	holdList, err := s.holds.ListHolds(ctx)
	if err != nil {
		return rep, err
	}
	holds := make(map[string]domain.OwnershipHold, len(holdList))
	for _, h := range holdList {
		holds[h.VMID] = h
	}
	local := make(map[string]bool, len(vms))
	done := func(vm *domain.VM, action, reason string) {
		rep.Done = append(rep.Done, domain.ReconcileItem{VMID: vm.ID, Name: vm.Name, Action: action, Reason: reason})
	}
	unexplained := func(id, name, action, reason string) {
		rep.Unexplained = append(rep.Unexplained, domain.ReconcileItem{VMID: id, Name: name, Action: action, Reason: reason})
	}
	var errs []error
	put := func(h domain.OwnershipHold) {
		if dryRun {
			return
		}
		// Write under the VM's lock, and only if the hold is still the one this pass
		// decided from: a concurrent reconcile or move may have changed it since.
		unlock, err := s.lockVM(ctx, h.VMID)
		if err != nil {
			errs = append(errs, err)
			return
		}
		defer unlock()
		prev, hadPrev := holds[h.VMID]
		cur, hasCur, err := s.holds.GetHold(ctx, h.VMID)
		if err != nil {
			errs = append(errs, err)
			return
		}
		if hasCur != hadPrev || (hasCur && (cur.State != prev.State || cur.Epoch != prev.Epoch || cur.MoveID != prev.MoveID)) {
			log.Info("reconcile: hold changed meanwhile; leaving it", "vm", h.VMID)
			return
		}
		h.UpdatedAt = s.clock.now()
		if err := s.holds.PutHold(ctx, h); err != nil {
			errs = append(errs, err)
		}
	}

	for _, vm := range vms {
		local[vm.ID] = true
		h, hasHold := holds[vm.ID]
		rec, hasRec, err := own.VMOwnership(vm.ID)
		if err != nil {
			return rep, err
		}
		switch {
		case !hasRec:
			reason := "held here, but the cluster has no record of it"
			if !hasHold {
				reason = "not held here, and the cluster has no record of it"
			} else if h.State == domain.OwnershipFenced {
				reason = "fenced here, and the cluster has no record of it"
			} else if h.State != domain.OwnershipHeld {
				reason = fmt.Sprintf("%s here for move %s, but the cluster has no record of it", h.State, h.MoveID)
			}
			action := "none"
			if hasHold && h.State == domain.OwnershipHeld {
				action = "reported to the cluster"
				if !dryRun {
					s.ensureOutbox(ctx, outboxVMKey+vm.ID)
				}
			}
			unexplained(vm.ID, vm.Name, action, reason)

		case rec.OwnerNode == self:
			switch {
			case !hasHold:
				if rec.MoveID == "" {
					put(domain.OwnershipHold{VMID: vm.ID, State: domain.OwnershipHeld, Epoch: rec.Epoch})
					done(vm, "held", "owned by this node in the cluster")
				} else {
					unexplained(vm.ID, vm.Name, "none", "owned here with move "+rec.MoveID+" open, but not held")
				}
			case h.State == domain.OwnershipFenced:
				// Only a newer epoch unfences: a replica that is behind must not.
				if rec.Epoch > h.Epoch && rec.MoveID == "" {
					put(domain.OwnershipHold{VMID: vm.ID, State: domain.OwnershipHeld, Epoch: rec.Epoch})
					done(vm, "held", "the cluster gave the vm back to this node")
				} else {
					unexplained(vm.ID, vm.Name, "none", "owned by this node in the cluster, but fenced here")
				}
			case h.State == domain.OwnershipHeld:
				if h.Epoch != rec.Epoch {
					put(domain.OwnershipHold{VMID: vm.ID, State: domain.OwnershipHeld, Epoch: rec.Epoch})
					done(vm, "epoch updated", fmt.Sprintf("hold at epoch %d, cluster at %d", h.Epoch, rec.Epoch))
				}
			case h.State == domain.OwnershipReleasing:
				mv, ok, err := own.VMMove(h.MoveID)
				if err != nil {
					return rep, err
				}
				if (ok && mv.Decided == domain.MoveAborted) || (!ok && rec.MoveID == "") {
					put(domain.OwnershipHold{VMID: vm.ID, State: domain.OwnershipHeld, Epoch: rec.Epoch})
					done(vm, "held again", "move "+h.MoveID+" was aborted")
				}
			case h.State == domain.OwnershipIncoming:
				if rec.Epoch > h.Epoch && rec.MoveID == "" {
					put(domain.OwnershipHold{VMID: vm.ID, State: domain.OwnershipHeld, Epoch: rec.Epoch})
					done(vm, "held", "move "+h.MoveID+" committed to this node")
				}
			}

		default: // another node owns it
			if hasHold && h.State == domain.OwnershipIncoming {
				mv, ok, err := own.VMMove(h.MoveID)
				if err != nil {
					return rep, err
				}
				if ok && mv.Decided == domain.MoveUndecided && mv.To == self {
					continue // still arriving
				}
				if !dryRun {
					errs = append(errs, s.deleteForReconcile(ctx, vm.ID))
				}
				done(vm, "deleted", "incoming copy for a move that was aborted or is unknown")
				continue
			}
			if committed := committedMoveFrom(own, vm.ID, self, rec.OwnerNode); committed != "" {
				if !dryRun {
					errs = append(errs, s.deleteForReconcile(ctx, vm.ID))
				}
				done(vm, "deleted", fmt.Sprintf("move %s to %s committed", committed, rec.OwnerNode))
				continue
			}
			if hasHold && h.State == domain.OwnershipReleasing {
				if mv, ok, _ := own.VMMove(h.MoveID); ok && mv.Decided == domain.MoveUndecided {
					continue // fenced until the move is decided
				}
			}
			if (!hasHold || h.State == domain.OwnershipFenced) && vm.State != domain.VMStateRunning {
				unexplained(vm.ID, vm.Name, "none", "owned by "+rec.OwnerNode+" in the cluster; not held here")
				continue
			}
			if !dryRun {
				errs = append(errs, s.fenceForReconcile(ctx, vm.ID, rec.Epoch))
			}
			unexplained(vm.ID, vm.Name, "stopped and fenced", fmt.Sprintf("owned by %s at epoch %d in the cluster, with no move from this node to explain it", rec.OwnerNode, rec.Epoch))
		}
	}

	for _, h := range holdList {
		if local[h.VMID] {
			continue
		}
		if h.State == domain.OwnershipIncoming {
			mv, ok, err := own.VMMove(h.MoveID)
			if err != nil {
				return rep, err
			}
			if !ok || mv.Decided == domain.MoveAborted {
				if !dryRun {
					errs = append(errs, s.holds.DeleteHold(ctx, h.VMID))
				}
				rep.Done = append(rep.Done, domain.ReconcileItem{VMID: h.VMID, Action: "discarded", Reason: "incoming hold for a move that was aborted or is unknown"})
				continue
			}
		}
		unexplained(h.VMID, "", "none", fmt.Sprintf("%s hold with no local vm", h.State))
	}

	owned, err := own.OwnedVMs(self)
	if err != nil {
		return rep, err
	}
	for _, rec := range owned {
		if local[rec.VMID] {
			continue
		}
		if rec.State == domain.VMRecordCreating && rec.MoveID == "" {
			// Checked before the store: a create stores its VM before it stops being marked.
			if _, running := s.creating.Load(rec.VMID); running {
				continue
			}
			if _, err := s.store.Get(ctx, rec.VMID); err == nil {
				continue // created since the list above
			} else if !errors.Is(err, domain.ErrNotFound) {
				return rep, err
			}
			if s.clock.now().Sub(rec.UpdatedAt) > creatingGrace {
				if !dryRun {
					if err := s.releaseReservation(ctx, rec.VMID); err != nil {
						errs = append(errs, fmt.Errorf("release name of vm %s: %w", rec.VMID, err))
						continue
					}
				}
				rep.Done = append(rep.Done, domain.ReconcileItem{VMID: rec.VMID, Name: rec.Name, Action: "released", Reason: "name reserved by a create that never finished"})
				continue
			}
		}
		unexplained(rec.VMID, rec.Name, "none", "the cluster has it owned by this node, but there is no local vm")
	}
	return rep, errors.Join(errs...)
}

// committedMoveFrom returns the ID of a committed move of vmID from self to owner, if any.
func committedMoveFrom(own ClusterOwnership, vmID, self, owner string) string {
	moves, err := own.VMMoves(vmID)
	if err != nil {
		return ""
	}
	for i := len(moves) - 1; i >= 0; i-- {
		m := moves[i]
		if m.Decided == domain.MoveCommitted && m.From == self && m.To == owner {
			return m.ID
		}
	}
	return ""
}

// deleteForReconcile deletes a local VM the cluster explains is no longer this node's.
func (s *VMService) deleteForReconcile(ctx context.Context, id string) error {
	done := s.markStopping(id)
	defer done()
	unlock, err := s.lockVM(ctx, id)
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.deleteVMLocked(ctx, id); err != nil && !errors.Is(err, domain.ErrNotFound) {
		return fmt.Errorf("delete vm %s: %w", id, err)
	}
	return nil
}

// releaseReservation deletes the cluster record of a create that never finished.
func (s *VMService) releaseReservation(ctx context.Context, vmID string) error {
	s.syncMu.RLock()
	cs := s.clusterSync
	s.syncMu.RUnlock()
	return cs.DeleteVM(ctx, vmID)
}

// fenceForReconcile marks the hold of a VM another node owns, at epoch, as fenced and stops it.
// The hold goes first, so no restart can slip in between.
func (s *VMService) fenceForReconcile(ctx context.Context, id string, epoch uint64) error {
	unlock, err := s.lockVM(ctx, id)
	if err != nil {
		return err
	}
	defer unlock()
	s.cancelRestart(id)
	if err := s.holds.PutHold(ctx, domain.OwnershipHold{VMID: id, State: domain.OwnershipFenced, Epoch: epoch, UpdatedAt: s.clock.now()}); err != nil {
		return err
	}
	vm, err := s.store.Get(ctx, id)
	if err != nil {
		return err
	}
	if vm.State != domain.VMStateRunning {
		return nil
	}
	if err := s.runtime.Stop(ctx, id, domain.WithStopGrace(vm.StopGrace())); err != nil {
		return fmt.Errorf("stop fenced vm %s: %w", id, err)
	}
	if err := s.store.UpdateState(ctx, id, domain.VMStateStopped, s.clock.now()); err != nil {
		return err
	}
	s.releaseRemoteDevices(ctx, id)
	s.emitStoppedByID(ctx, id)
	return nil
}
