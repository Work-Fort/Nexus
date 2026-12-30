// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
)

var _ domain.WorkloadEvictor = (*VMService)(nil)

// SetPeerTransport configures the multi-link EndpointPool and HTTP client used for live peer
// VM migrations and workload evictions.
func (s *VMService) SetPeerTransport(pool domain.PeerEndpoints, client *http.Client) {
	s.syncMu.Lock()
	s.peerPool = pool
	s.peerHTTP = client
	s.syncMu.Unlock()
}

func (s *VMService) peerTransportState() (domain.PeerEndpoints, *http.Client) {
	s.syncMu.RLock()
	pool := s.peerPool
	hc := s.peerHTTP
	s.syncMu.RUnlock()
	if hc == nil {
		// No overall timeout: a migration takes as long as its archive takes
		// to send. The caller's context ends it.
		hc = &http.Client{}
	}
	return pool, hc
}

// MigrateVM stops (if running), exports, streams to targetNode/targetURL via /v1/vms/import,
// optionally restarts at destination, and deletes the source copy. On failure it best-effort
// restarts the source VM when it was originally running.
func (s *VMService) MigrateVM(ctx context.Context, ref, targetNode, targetURL string, start bool) (*domain.MigratedWorkload, error) {
	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return nil, err
	}
	// The destination takes the archive as this host's own, so it can't check.
	if err := s.authorizePrivileged(ctx, vm.Owner, vm.Tags, vm.Runtime, vm.Init, vm.NestedContainers); err != nil {
		return nil, err
	}
	// Every attached drive moves with the VM.
	if err := s.authorizeVMDrives(ctx, vm.ID, driveVMCaps...); err != nil {
		return nil, err
	}
	// A credential never leaves this node: refuse before anything stops.
	if err := s.refuseProtectedVMDrives(ctx, vm.ID, "migrate"); err != nil {
		return nil, err
	}
	ctx = authorized(ctx) // stopping, exporting and deleting are part of migrating
	if vm.Draining() {
		return nil, fmt.Errorf("VM %s is draining and can be migrated once it has stopped: %w", vm.Name, domain.ErrInvalidState)
	}
	fromNode := s.nodeID()
	wasRunning := vm.State == domain.VMStateRunning

	res := &domain.MigratedWorkload{
		ID:         vm.ID,
		Name:       vm.Name,
		FromNode:   fromNode,
		ToNode:     targetNode,
		WasRunning: wasRunning,
	}

	pool, hc := s.peerTransportState()
	targetNode = strings.TrimSpace(targetNode)
	targetURL = strings.TrimRight(strings.TrimSpace(targetURL), "/")
	if targetNode == "" && targetURL == "" {
		return nil, fmt.Errorf("target_node or target_url is required: %w", domain.ErrValidation)
	}
	if targetNode != "" && (pool == nil || !pool.Known(targetNode)) && targetURL == "" {
		return nil, fmt.Errorf("unknown migration target peer %q: %w", targetNode, domain.ErrValidation)
	}

	if wasRunning {
		// StopVM takes the VM's lock itself, and lets go of it during the
		// grace period, so it runs before the lock is taken below.
		if err := s.StopVM(ctx, vm.ID); err != nil {
			return nil, fmt.Errorf("stop local VM before migration: %w", err)
		}
	}

	// From here until the local copy is deleted or started again, nothing may
	// start the VM. Unlike the other operations on a stopped VM, migrating
	// cancels a pending restart: the VM is leaving this node.
	unlock, err := s.lockVM(ctx, vm.ID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	// Only the holder may move a VM away: a fenced or releasing copy must not
	// reappear, held, on another node.
	if err := s.checkHeld(ctx, vm.ID); err != nil {
		return nil, err
	}
	if vm, err = s.store.Get(ctx, vm.ID); err != nil {
		return nil, err
	}
	if vm.Draining() {
		return nil, fmt.Errorf("VM %s is draining and can be migrated once it has stopped: %w", vm.Name, domain.ErrInvalidState)
	}
	if vm.State == domain.VMStateRunning {
		return nil, fmt.Errorf("VM %s was started while it was being migrated: %w", vm.Name, domain.ErrInvalidState)
	}
	// Enrollment or backfill may have protected a drive since the check
	// above; under the VM lock nothing can attach or bind one any more.
	if err := s.refuseProtectedVMDrives(ctx, vm.ID, "migrate"); err != nil {
		return nil, err
	}
	s.cancelRestart(vm.ID)

	restoreOnError := func() {
		if !wasRunning {
			return
		}
		rCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if rErr := s.startVMLocked(rCtx, vm.ID, nil); rErr != nil {
			log.Warn("failed to restart local VM after failed migration", "id", vm.ID, "name", vm.Name, "err", rErr)
		}
	}

	wantStart := wasRunning && start
	path := fmt.Sprintf("/v1/vms/import?start=%t", wantStart)

	// The archive is piped straight into the request body as it is written,
	// so no copy of it is held in memory.
	pr, pw := io.Pipe()
	exportCtx, cancelExport := context.WithCancel(ctx)
	defer cancelExport()
	exportDone := make(chan error, 1)
	// Device classes travel in the manifest and the target checks them against
	// its inventory and policy before the cutover; explicit device mappings
	// are host-specific and stay behind.
	if s.deviceStore != nil {
		if devs, err := s.deviceStore.GetDevicesByVM(ctx, vm.ID); err == nil && len(devs) > 0 {
			log.Warn("migrate: explicit device mappings are not carried to the target", "id", vm.ID, "name", vm.Name, "devices", len(devs))
		}
	}
	go func() {
		err := s.exportVMLocked(exportCtx, vm.ID, false, true, pw)
		pw.CloseWithError(err)
		exportDone <- err
	}()
	// finishExport stops the export, if it still runs, and returns its error.
	finishExport := func(cause error) error {
		pr.CloseWithError(cause)
		cancelExport()
		return <-exportDone
	}

	var resp *http.Response
	var chosenBase string
	if targetNode != "" && pool != nil && pool.Known(targetNode) {
		resp, chosenBase, err = pool.DoOnce(ctx, hc, targetNode, http.MethodPost, path, pr, "application/zstd")
	} else {
		var req *http.Request
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, targetURL+path, pr)
		if err == nil {
			req.Header.Set("Content-Type", "application/zstd")
			chosenBase = targetURL
			resp, err = hc.Do(req)
		}
	}
	if err != nil {
		exportErr := finishExport(err)
		restoreOnError()
		if exportErr != nil && !errors.Is(exportErr, io.ErrClosedPipe) && !errors.Is(exportErr, context.Canceled) && !errors.Is(exportErr, err) {
			return nil, fmt.Errorf("export VM for migration: %w", exportErr)
		}
		return nil, fmt.Errorf("send VM archive to %s: %w", chosenBase, err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		exportErr := finishExport(errMigrationRejected)
		restoreOnError()
		if exportErr != nil && !errors.Is(exportErr, errMigrationRejected) && !errors.Is(exportErr, io.ErrClosedPipe) && !errors.Is(exportErr, context.Canceled) {
			return nil, fmt.Errorf("export VM for migration: %w (destination %s answered %d: %s)",
				exportErr, chosenBase, resp.StatusCode, strings.TrimSpace(string(respBody)))
		}
		return nil, fmt.Errorf("destination %s rejected import (%d): %s", chosenBase, resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	// The destination accepts an archive only after reading it to its end,
	// so the export has finished.
	if exportErr := finishExport(errMigrationAccepted); exportErr != nil {
		log.Debug("export ended with an error after the destination accepted the VM", "id", vm.ID, "err", exportErr)
	}

	var importResp struct {
		VM struct {
			ID string `json:"id"`
		} `json:"vm"`
	}
	if err := json.Unmarshal(respBody, &importResp); err == nil {
		res.NewID = importResp.VM.ID
	}

	// The VM now lives on the destination. Its drives go with it, so moving
	// it back finds no drive of the same name here.
	done := s.markStopping(vm.ID)
	err = s.deleteVMAndDrivesLocked(ctx, vm.ID)
	done()
	if err != nil {
		res.CleanupError = err.Error()
		log.Warn("migrated VM succeeded on destination, local cleanup incomplete", "id", vm.ID, "dest", chosenBase, "err", err)
	}
	log.Info("migrated VM", "id", vm.ID, "name", vm.Name, "from", fromNode, "to", chosenBase, "new_id", res.NewID, "started", wantStart)
	return res, nil
}

var (
	errMigrationRejected = errors.New("destination rejected the migration")
	errMigrationAccepted = errors.New("destination accepted the migration")
)

// deleteVMAndDrivesLocked deletes VM id, whose lock the caller holds after
// marking it as stopping, and then the drives that were attached only to it:
// their volumes and their records. A drive another VM here still uses stays.
// Every failure is returned.
func (s *VMService) deleteVMAndDrivesLocked(ctx context.Context, id string) error {
	var drives []*domain.Drive
	if s.driveStore != nil {
		ds, err := s.driveStore.GetDrivesByVM(ctx, id)
		if err != nil {
			return fmt.Errorf("get drives: %w", err)
		}
		drives = ds
	}
	if err := s.deleteVMLocked(ctx, id); err != nil {
		return err
	}
	var errs []error
	for _, d := range drives {
		if err := s.deleteDetachedDrive(ctx, id, d); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// deleteDetachedDrive deletes drive d, which was attached to the deleted VM
// vmID, unless another VM still uses it. It holds the drive's tier lock, so
// no tier transition runs meanwhile, and removes the data from whichever
// tier holds it.
func (s *VMService) deleteDetachedDrive(ctx context.Context, vmID string, d *domain.Drive) error {
	unlock, err := s.lockDriveTier(ctx, d.ID)
	if err != nil {
		return fmt.Errorf("drive %s: %w", d.Name, err)
	}
	defer unlock()
	cur, err := s.driveStore.GetDrive(ctx, d.ID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("drive %s: %w", d.Name, err)
	}
	if _, still := cur.Attachment(vmID); still {
		return fmt.Errorf("drive %s: still attached to the deleted VM", cur.Name)
	}
	if cur.Attached() {
		log.Info("drive kept: another VM uses it", "drive", cur.Name, "attached", describeAttachments(cur))
		return nil
	}
	// Its snapshots stay here (a migration takes no pre-delete snapshot).
	if err := s.recordDriveDeleted(ctx, cur); err != nil {
		return err
	}
	if err := s.deleteDriveDataLocked(ctx, cur); err != nil {
		return fmt.Errorf("delete data of drive %s: %w", cur.Name, err)
	}
	if err := s.driveStore.DeleteDrive(ctx, cur.ID); err != nil {
		return fmt.Errorf("delete drive record %s: %w", cur.Name, err)
	}
	s.syncDriveDeleted(ctx, cur.ID)
	log.Info("drive deleted", "id", cur.ID, "name", cur.Name, "with_vm", vmID, "principal", principalName(ctx))
	return nil
}

// EvictWorkloads migrates local running non-pinned VMs matching req.SourceTaints onto eligible
// candidate peers (respecting taints, ephemeral flags, PreferPermanent, and PreferredTarget).
func (s *VMService) EvictWorkloads(ctx context.Context, req domain.EvictionRequest) ([]domain.MigratedWorkload, error) {
	ctx = authorized(ctx) // evicting is an action on the node
	s.evictMu.Lock()
	defer s.evictMu.Unlock()

	localNode := s.nodeID()
	if strings.TrimSpace(req.SourceNode) == "" {
		req.SourceNode = localNode
	}

	vms, err := s.ListVMs(ctx, domain.VMFilter{})
	if err != nil {
		return nil, fmt.Errorf("list VMs for eviction: %w", err)
	}

	pool, _ := s.peerTransportState()
	var results []domain.MigratedWorkload
	rrOffset := 0

	for _, vm := range vms {
		if vm.State != domain.VMStateRunning {
			continue
		}
		if localNode != "" && vm.NodeID != "" && vm.NodeID != localNode {
			continue
		}
		if !domain.ShouldEvictForTaints(req.SourceTaints, vm.Tags) {
			continue
		}

		target := pickEvictionTarget(req, vm.Tags, pool, rrOffset)
		if target == "" {
			results = append(results, domain.MigratedWorkload{
				ID:         vm.ID,
				Name:       vm.Name,
				FromNode:   req.SourceNode,
				WasRunning: true,
				Error:      "no eligible destination peer admits workload",
			})
			continue
		}
		rrOffset++

		mig, mErr := s.MigrateVM(ctx, vm.ID, target, "", true)
		if mErr != nil {
			results = append(results, domain.MigratedWorkload{
				ID:         vm.ID,
				Name:       vm.Name,
				FromNode:   req.SourceNode,
				ToNode:     target,
				WasRunning: true,
				Error:      mErr.Error(),
			})
			continue
		}
		results = append(results, *mig)
	}
	return results, nil
}

func pickEvictionTarget(req domain.EvictionRequest, tags []string, pool domain.PeerEndpoints, rrOffset int) string {
	type scored struct {
		name        string
		isPreferred bool
		ephemRank   int
		penalty     int
	}

	var eligible []scored
	for _, cand := range req.Candidates {
		if cand.Name == "" || cand.Name == req.SourceNode {
			continue
		}
		if pool != nil && !pool.Known(cand.Name) {
			continue
		}
		admitted, penalty := domain.PeerAdmitsVM(cand, tags)
		if !admitted {
			continue
		}
		ephemRank := 0
		if req.PreferPermanent && cand.Ephemeral {
			ephemRank = 1
		}
		eligible = append(eligible, scored{
			name:        cand.Name,
			isPreferred: req.PreferredTarget != "" && cand.Name == req.PreferredTarget,
			ephemRank:   ephemRank,
			penalty:     penalty,
		})
	}
	if len(eligible) == 0 {
		return ""
	}

	sort.SliceStable(eligible, func(i, j int) bool {
		if eligible[i].isPreferred != eligible[j].isPreferred {
			return eligible[i].isPreferred
		}
		if eligible[i].ephemRank != eligible[j].ephemRank {
			return eligible[i].ephemRank < eligible[j].ephemRank
		}
		if eligible[i].penalty != eligible[j].penalty {
			return eligible[i].penalty < eligible[j].penalty
		}
		return eligible[i].name < eligible[j].name
	})

	// Spread multiple evicted workloads across tied top-ranked peers.
	best := eligible[0]
	tied := 1
	for tied < len(eligible) &&
		eligible[tied].isPreferred == best.isPreferred &&
		eligible[tied].ephemRank == best.ephemRank &&
		eligible[tied].penalty == best.penalty {
		tied++
	}
	return eligible[rrOffset%tied].name
}

// Compile-time check for sync.Mutex usage on VMService.
var _ = (*sync.Mutex)(nil)
