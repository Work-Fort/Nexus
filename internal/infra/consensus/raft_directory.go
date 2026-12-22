// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"go.etcd.io/raft/v3"
)

// explicitRaftID is the Raft ID the config gives this node: RaftConfig.RaftID, else the RaftID of
// its own entry in Peers (0 when neither sets one).
func explicitRaftID(cfg RaftConfig) uint64 {
	if cfg.RaftID != 0 {
		return cfg.RaftID
	}
	for _, p := range cfg.Peers {
		if p.ID == cfg.ID && p.RaftID != 0 {
			return p.RaftID
		}
	}
	return 0
}

// applyConfigAddrsLocked applies the configured addresses of known peers to the peer table
// loaded from storage. Raft IDs and membership never change here: a configured peer the table
// doesn't know is added only when it names a Raft ID nobody holds. Caller holds n.mu.
func (n *RaftNode) applyConfigAddrsLocked(peers []PeerConfig) {
	for _, cp := range peers {
		addr := strings.TrimRight(strings.TrimSpace(cp.Addr), "/")
		if cp.ID == "" {
			continue
		}
		rid, known := n.idByName[cp.ID]
		if !known {
			if cp.RaftID == 0 || addr == "" {
				continue
			}
			if _, taken := n.peersByID[cp.RaftID]; taken {
				continue
			}
			p := cp
			p.Addr = addr
			if p.Role == "" {
				p.Role = RoleVoter
			}
			n.peersByID[p.RaftID] = p
			n.idByName[p.ID] = p.RaftID
			continue
		}
		if cp.RaftID != 0 && cp.RaftID != rid && n.logger != nil {
			n.logger.Warn("raft peer: configured raft_id differs from the stored one; keeping the stored id",
				"component", "raft", "peer", cp.ID, "configured", cp.RaftID, "stored", rid)
		}
		if addr == "" {
			continue
		}
		p := n.peersByID[rid]
		p.Addr = addr
		p.FallbackAddrs = cleanAddrs(cp.FallbackAddrs)
		n.peersByID[rid] = p
	}
}

// mergeDirectoryLocked applies the directory's node records to the peer table: each record with
// a Raft ID sets that peer's name, address, fallback addresses and role. Peers the directory
// doesn't name are kept (seeds and members not registered yet). This node's own Raft ID never
// changes at run time. A removed record drops its peer once the membership no longer has it. It
// reports whether the table changed. Caller holds n.mu.
func (n *RaftNode) mergeDirectoryLocked() bool {
	if n.clusterFSM == nil {
		return false
	}
	nodes, err := n.clusterFSM.allNodes()
	if err != nil {
		return false
	}
	changed := false
	for _, rec := range nodes {
		if rec.RaftID == 0 || rec.ID == "" {
			continue
		}
		if rec.Removed {
			// Still a member (the configuration change hasn't applied): keep reaching it.
			p, ok := n.peersByID[rec.RaftID]
			if ok && p.ID == rec.ID && rec.RaftID != n.raftID && !n.isMemberLocked(rec.RaftID) {
				delete(n.peersByID, rec.RaftID)
				if n.idByName[rec.ID] == rec.RaftID {
					delete(n.idByName, rec.ID)
				}
				changed = true
			}
			continue
		}
		if rec.ID == n.id && n.raftID != 0 && rec.RaftID != n.raftID {
			if n.logger != nil {
				n.logger.Warn("raft directory: own record has another raft id; ignoring it",
					"component", "raft", "node", rec.ID, "directory", rec.RaftID, "own", n.raftID)
			}
			continue
		}
		cur, had := n.peersByID[rec.RaftID]
		next := cur
		next.ID = rec.ID
		next.RaftID = rec.RaftID
		if rec.Addr != "" {
			next.Addr = rec.Addr
			next.FallbackAddrs = append([]string(nil), rec.FallbackAddrs...)
		}
		if rec.Role != "" {
			next.Role = rec.Role
		}
		if next.Role == "" {
			next.Role = RoleVoter
		}
		if oldRID, ok := n.idByName[rec.ID]; ok && oldRID != rec.RaftID {
			delete(n.peersByID, oldRID)
			changed = true
		}
		if had && cur.ID != rec.ID {
			delete(n.idByName, cur.ID)
		}
		if !had || !samePeer(cur, next) {
			n.peersByID[rec.RaftID] = next
			changed = true
		}
		n.idByName[rec.ID] = rec.RaftID
	}
	return changed
}

func samePeer(a, b PeerConfig) bool {
	return a.ID == b.ID && a.RaftID == b.RaftID && a.Addr == b.Addr && a.Role == b.Role &&
		slices.Equal(a.FallbackAddrs, b.FallbackAddrs)
}

func (n *RaftNode) isMemberLocked(rid uint64) bool {
	return n.confState != nil && (slices.Contains(n.confState.Voters, rid) || slices.Contains(n.confState.Learners, rid))
}

// RemovedNodes returns the names of the nodes the directory marks removed.
func (n *RaftNode) RemovedNodes() map[string]bool {
	out := map[string]bool{}
	for _, rec := range n.allDirectory() {
		if rec.Removed {
			out[rec.ID] = true
		}
	}
	return out
}

// Directory returns the live node records replicated in the state machine (nil without one).
func (n *RaftNode) Directory() []ClusterNodeRecord {
	return liveNodes(n.allDirectory())
}

func (n *RaftNode) allDirectory() []ClusterNodeRecord {
	if n.clusterFSM == nil {
		return nil
	}
	nodes, err := n.clusterFSM.allNodes()
	if err != nil {
		return nil
	}
	return nodes
}

// AddDirectoryListener registers fn to be called with the full directory, removed records
// included so that fn can drop them, whenever it changes.
// fn is called once right away when the directory is not empty.
func (n *RaftNode) AddDirectoryListener(fn func([]ClusterNodeRecord)) {
	if fn == nil {
		return
	}
	n.dirMu.Lock()
	n.dirListeners = append(n.dirListeners, fn)
	n.dirMu.Unlock()
	if nodes := n.allDirectory(); len(nodes) > 0 {
		fn(nodes)
	}
}

func (n *RaftNode) notifyDirectory() {
	n.dirMu.Lock()
	ls := slices.Clone(n.dirListeners)
	n.dirMu.Unlock()
	if len(ls) == 0 {
		return
	}
	nodes := n.allDirectory()
	for _, fn := range ls {
		fn(nodes)
	}
}

// maxKnownRaftIDLocked is the highest Raft ID in the peer table or the membership. It is the
// floor for new IDs, so members that predate the directory are never handed out again.
func (n *RaftNode) maxKnownRaftIDLocked() uint64 {
	var m uint64
	for rid := range n.peersByID {
		m = max(m, rid)
	}
	if n.confState != nil {
		for _, rid := range n.confState.Voters {
			m = max(m, rid)
		}
		for _, rid := range n.confState.Learners {
			m = max(m, rid)
		}
	}
	return m
}

// RegisterNode writes rec into the directory on the leader (OpRegisterNode) and returns the
// stored record, with its Raft ID.
func (n *RaftNode) RegisterNode(ctx context.Context, rec ClusterNodeRecord) (ClusterNodeRecord, error) {
	if n.clusterFSM == nil {
		return ClusterNodeRecord{}, errors.New("the directory needs the cluster state machine")
	}
	cmd, err := n.RegisterNodeCommand(rec)
	if err != nil {
		return ClusterNodeRecord{}, err
	}
	if err := n.ProposeChecked(ctx, cmd); err != nil {
		return ClusterNodeRecord{}, err
	}
	stored, ok, err := n.clusterFSM.Node(rec.ID)
	if err != nil {
		return ClusterNodeRecord{}, err
	}
	if !ok {
		return ClusterNodeRecord{}, fmt.Errorf("node %s missing after registration", rec.ID)
	}
	return stored, nil
}

// RegisterNodeCommand builds the OpRegisterNode command for rec, with this node's floor for new
// Raft IDs.
func (n *RaftNode) RegisterNodeCommand(rec ClusterNodeRecord) (CoordinationCommand, error) {
	n.mu.Lock()
	floor := n.maxKnownRaftIDLocked()
	member := rec.RaftID != 0 && n.idByName[rec.ID] == rec.RaftID && n.isMemberLocked(rec.RaftID)
	n.mu.Unlock()
	raw, err := json.Marshal(RegisterNodePayload{Node: rec, MinRaftID: floor, Member: member})
	if err != nil {
		return CoordinationCommand{}, err
	}
	return CoordinationCommand{Op: OpRegisterNode, NodeID: rec.ID, Payload: raw, RequestID: NewRequestID()}, nil
}

// SyncPath is the leader endpoint followers post cluster-state commands to.
const SyncPath = "/v1/cluster/sync"

// ProposeOrForward applies cmd on the leader: directly when this node leads, else by posting it
// to the leader's SyncPath with client. The result is the command's own outcome, as with
// ProposeChecked; a refused condition comes back as *ConflictError either way.
func (n *RaftNode) ProposeOrForward(ctx context.Context, client *http.Client, cmd CoordinationCommand) error {
	if cmd.RequestID == "" {
		cmd.RequestID = NewRequestID()
	}
	_, leaderAddr, isLeader := n.LeaderAddr()
	if isLeader {
		return n.ProposeChecked(ctx, cmd)
	}
	if strings.TrimSpace(leaderAddr) == "" {
		return ErrNoLeader
	}
	return ForwardToLeader(ctx, client, leaderAddr, cmd)
}

// ErrNoLeader means no Raft leader is known right now.
var ErrNoLeader = errors.New("no elected raft leader")

// ForwardToLeader posts cmd to leaderAddr's SyncPath. A 409 answer decodes into *ConflictError.
func ForwardToLeader(ctx context.Context, client *http.Client, leaderAddr string, cmd CoordinationCommand) error {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	body, err := json.Marshal(cmd)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(leaderAddr, "/")+SyncPath, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode == http.StatusOK:
		return nil
	case resp.StatusCode == http.StatusConflict:
		var ce ConflictError
		if json.Unmarshal(raw, &ce) == nil && ce.Check != "" {
			return &ce
		}
		return fmt.Errorf("leader sync %s: HTTP 409: %s", leaderAddr, strings.TrimSpace(string(raw)))
	default:
		return fmt.Errorf("leader sync %s returned HTTP %d", leaderAddr, resp.StatusCode)
	}
}

// EnsureDirectory brings the directory up to date with what this node knows, so clusters formed
// before the directory existed fill it in:
//
//   - on the leader, every member of the Raft configuration missing from the directory is
//     registered with its known Raft ID and address;
//   - every node registers its own record when it is missing, has no Raft ID, or its address or
//     fallback addresses differ from self's (a changed address in config applies on restart).
//
// Registration never changes a Raft ID or the membership.
func (n *RaftNode) EnsureDirectory(ctx context.Context, client *http.Client, self PeerConfig) error {
	if n.clusterFSM == nil {
		return nil
	}
	n.mu.Lock()
	isLeader := !n.closed && n.rn.Status().RaftState == raft.StateLeader
	var members []PeerConfig
	if isLeader && n.confState != nil {
		for _, rid := range append(append([]uint64(nil), n.confState.Voters...), n.confState.Learners...) {
			if p, ok := n.peersByID[rid]; ok && p.ID != "" {
				members = append(members, p)
			}
		}
	}
	ownRID := n.raftID
	n.mu.Unlock()

	var errs []error
	for _, p := range members {
		if p.ID == n.id {
			continue
		}
		if rec, ok, err := n.clusterFSM.Node(p.ID); err != nil || (ok && rec.RaftID != 0) {
			continue
		}
		if _, err := n.RegisterNode(ctx, ClusterNodeRecord{
			ID: p.ID, RaftID: p.RaftID, Addr: p.Addr, FallbackAddrs: p.FallbackAddrs, Role: p.Role,
		}); err != nil {
			errs = append(errs, fmt.Errorf("seed directory record of %s: %w", p.ID, err))
		}
	}

	want := ClusterNodeRecord{
		ID:            n.id,
		RaftID:        ownRID,
		Addr:          strings.TrimRight(strings.TrimSpace(self.Addr), "/"),
		FallbackAddrs: cleanAddrs(self.FallbackAddrs),
		Role:          n.role,
	}
	rec, ok, err := n.clusterFSM.Node(n.id)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	stale := !ok || rec.RaftID == 0 || (rec.Role != want.Role) ||
		(want.Addr != "" && (rec.Addr != want.Addr || !slices.Equal(rec.FallbackAddrs, want.FallbackAddrs)))
	// A removed node does not register itself again; it has to be added with a new ID.
	if stale && !(ok && rec.Removed && rec.RaftID == ownRID) {
		cmd, err := n.RegisterNodeCommand(want)
		if err == nil {
			err = n.ProposeOrForward(ctx, client, cmd)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("register own directory record: %w", err))
		}
	}
	return errors.Join(errs...)
}

// RunDirectoryKeeper calls EnsureDirectory now and then every interval until ctx ends.
func (n *RaftNode) RunDirectoryKeeper(ctx context.Context, client *http.Client, self PeerConfig, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := n.EnsureDirectory(ctx, client, self); err != nil && n.logger != nil && !errors.Is(err, ErrNoLeader) {
			n.logger.Debug("raft directory: update pending", "component", "raft", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
