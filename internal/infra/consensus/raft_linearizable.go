// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ErrUnavailable reports that a linearizable read could not be confirmed: the cluster has no
// quorum or leader, this node is behind, or the wait timed out. Callers fail closed (503).
var ErrUnavailable = errors.New("consensus: linearizable read unavailable")

// LinearizableRead confirms with a Raft read index (ReadOnlySafe, a quorum heartbeat round) the
// leader's commit index and waits until this node's FSM applied at least that index, so a local
// read that follows sees every write committed before the call. It fails closed with
// ErrUnavailable on quorum loss, no leader, a stopped FSM or after max.
func (n *RaftNode) LinearizableRead(ctx context.Context, max time.Duration) (uint64, error) {
	ctx, cancel := context.WithTimeout(ctx, max)
	defer cancel()
	ch := make(chan uint64, 1)
	var key string
	ask := func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		if n.closed || n.rn.Status().Lead == 0 {
			return false
		}
		if n.reads == nil {
			n.reads = map[string]chan uint64{}
		}
		if key != "" {
			delete(n.reads, key)
		}
		n.readSeq++
		key = fmt.Sprintf("read/%s/%d", n.id, n.readSeq)
		n.reads[key] = ch
		n.rn.ReadIndex([]byte(key))
		return true
	}
	defer func() {
		n.mu.Lock()
		delete(n.reads, key)
		n.mu.Unlock()
	}()
	tk := time.NewTicker(10 * time.Millisecond)
	defer tk.Stop()
	asked := ask()
	askedAt := time.Now()
	var idx uint64
	got := false
	for {
		if asked && !got {
			_ = n.drainMessages(ctx)
		}
		if !got {
			select {
			case idx = <-ch:
				got = true
			default:
			}
		}
		if got {
			n.mu.Lock()
			applied := n.lastApplied
			n.mu.Unlock()
			if n.clusterFSM != nil && n.clusterFSM.Stopped() != nil {
				return 0, ErrUnavailable
			}
			if applied >= idx {
				return idx, nil
			}
		}
		select {
		case <-ctx.Done():
			return 0, fmt.Errorf("%w: %v", ErrUnavailable, ctx.Err())
		case <-tk.C:
		}
		if !got && (!asked || time.Since(askedAt) >= gateRetry) {
			asked = ask()
			askedAt = time.Now()
		}
	}
}
