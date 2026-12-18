// SPDX-License-Identifier: Apache-2.0
package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/transport"
)

var _ domain.WorkloadEvictor = (*VMService)(nil)

// SetPeerTransport configures the multi-link EndpointPool and HTTP client used for live peer
// VM migrations and workload evictions.
func (s *VMService) SetPeerTransport(pool *transport.EndpointPool, client *http.Client) {
	s.syncMu.Lock()
	s.peerPool = pool
	s.peerHTTP = client
	s.syncMu.Unlock()
}

func (s *VMService) peerTransportState() (*transport.EndpointPool, *http.Client) {
	s.syncMu.RLock()
	pool := s.peerPool
	hc := s.peerHTTP
	s.syncMu.RUnlock()
	if hc == nil {
		hc = &http.Client{Timeout: 2 * time.Minute}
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
	if vm, err = s.store.Get(ctx, vm.ID); err != nil {
		return nil, err
	}
	if vm.Draining() {
		return nil, fmt.Errorf("VM %s is draining and can be migrated once it has stopped: %w", vm.Name, domain.ErrInvalidState)
	}
	if vm.State == domain.VMStateRunning {
		return nil, fmt.Errorf("VM %s was started while it was being migrated: %w", vm.Name, domain.ErrInvalidState)
	}
	s.cancelRestart(vm.ID)

	restoreOnError := func() {
		if !wasRunning {
			return
		}
		rCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if rErr := s.startVMLocked(rCtx, vm.ID); rErr != nil {
			log.Warn("failed to restart local VM after failed migration", "id", vm.ID, "name", vm.Name, "err", rErr)
		}
	}

	var archive bytes.Buffer
	if err := s.exportVMLocked(ctx, vm.ID, false, true, &archive); err != nil {
		restoreOnError()
		return nil, fmt.Errorf("export VM for migration: %w", err)
	}

	wantStart := wasRunning && start
	path := fmt.Sprintf("/v1/vms/import?start=%t", wantStart)
	payload := archive.Bytes()

	var resp *http.Response
	var chosenBase string
	if targetNode != "" && pool != nil && pool.Known(targetNode) {
		resp, chosenBase, err = pool.Do(ctx, hc, targetNode, http.MethodPost, path, payload, "application/zstd")
	} else {
		req, rErr := http.NewRequestWithContext(ctx, http.MethodPost, targetURL+path, bytes.NewReader(payload))
		if rErr != nil {
			restoreOnError()
			return nil, fmt.Errorf("build migration request: %w", rErr)
		}
		req.Header.Set("Content-Type", "application/zstd")
		chosenBase = targetURL
		resp, err = hc.Do(req)
	}
	if err != nil {
		restoreOnError()
		return nil, fmt.Errorf("send VM archive to %s: %w", chosenBase, err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		restoreOnError()
		return nil, fmt.Errorf("destination %s rejected import (%d): %s", chosenBase, resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var importResp struct {
		VM struct {
			ID string `json:"id"`
		} `json:"vm"`
	}
	if err := json.Unmarshal(respBody, &importResp); err == nil {
		res.NewID = importResp.VM.ID
	}

	done := s.markStopping(vm.ID)
	err = s.deleteVMLocked(ctx, vm.ID)
	done()
	if err != nil {
		log.Warn("migrated VM succeeded on destination, local cleanup incomplete", "id", vm.ID, "dest", chosenBase, "err", err)
	}
	log.Info("migrated VM", "id", vm.ID, "name", vm.Name, "from", fromNode, "to", chosenBase, "new_id", res.NewID, "started", wantStart)
	return res, nil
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

func pickEvictionTarget(req domain.EvictionRequest, tags []string, pool *transport.EndpointPool, rrOffset int) string {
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
