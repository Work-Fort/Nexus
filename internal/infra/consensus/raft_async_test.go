// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.etcd.io/raft/v3/raftpb"
)

// blockingTransport wraps a transport and hangs sends to blocked peers until the peer is
// unblocked (or the RPC context ends, which the tests set far beyond any test duration).
type blockingTransport struct {
	inner   RaftTransport
	mu      sync.Mutex
	blocked map[string]chan struct{}
}

func (b *blockingTransport) setBlocked(id string, v bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.blocked == nil {
		b.blocked = map[string]chan struct{}{}
	}
	ch, isBlocked := b.blocked[id]
	switch {
	case v && !isBlocked:
		b.blocked[id] = make(chan struct{})
	case !v && isBlocked:
		close(ch)
		delete(b.blocked, id)
	}
}

func (b *blockingTransport) unblockAll() {
	b.mu.Lock()
	ids := make([]string, 0, len(b.blocked))
	for id := range b.blocked {
		ids = append(ids, id)
	}
	b.mu.Unlock()
	for _, id := range ids {
		b.setBlocked(id, false)
	}
}

func (b *blockingTransport) Send(ctx context.Context, peer PeerConfig, msg *raftpb.Message) error {
	b.mu.Lock()
	ch, blk := b.blocked[peer.ID]
	b.mu.Unlock()
	if blk {
		select {
		case <-ch:
			return errors.New("peer unblocked")
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return b.inner.Send(ctx, peer, msg)
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type asyncCluster struct {
	nodes map[string]*RaftNode
	tr    map[string]*blockingTransport
}

func newAsyncCluster(t *testing.T, logger *slog.Logger) *asyncCluster {
	t.Helper()
	net := NewInMemNetwork()
	peers := []PeerConfig{
		{ID: "node1", Role: RoleVoter},
		{ID: "node2", Role: RoleVoter},
		{ID: "witness", Role: RoleWitness},
		{ID: "laptop1", Role: RoleNonVoter},
	}
	c := &asyncCluster{nodes: map[string]*RaftNode{}, tr: map[string]*blockingTransport{}}
	dir := t.TempDir()
	roles := map[string]NodeRole{"node1": RoleVoter, "node2": RoleVoter, "witness": RoleWitness, "laptop1": RoleNonVoter}
	for id, role := range roles {
		bt := &blockingTransport{inner: net.TransportFor(id)}
		cfg := RaftConfig{
			ID: id, Role: role, Peers: peers, DBPath: filepath.Join(dir, id+".db"),
			Transport: bt, AsyncSend: true, RPCTimeout: time.Minute,
		}
		if id == "node1" {
			cfg.Logger = logger
		}
		n, err := NewRaftNode(cfg)
		if err != nil {
			t.Fatalf("NewRaftNode(%s): %v", id, err)
		}
		net.Register(n)
		c.nodes[id] = n
		c.tr[id] = bt
	}
	t.Cleanup(func() {
		c.unblockAll()
		for _, n := range c.nodes {
			_ = n.Close()
		}
	})
	return c
}

func (c *asyncCluster) unblockAll() {
	for _, tr := range c.tr {
		tr.unblockAll()
	}
}

// tickGuard bounds how long a Tick may take. The transport hangs until released, so a Tick
// that waits on a send never returns; the guard is generous and only catches that.
const tickGuard = 10 * time.Second

func mustReturn(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(tickGuard):
		t.Fatalf("%s did not return within %v: it is waiting on an unreachable peer", what, tickGuard)
	}
}

func (c *asyncCluster) elect(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	if _, err := c.nodes["node1"].StartElection(ctx); err != nil {
		t.Fatalf("StartElection: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, lead, _, _ := c.nodes["node1"].Status(); lead {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("node1 did not become leader")
}

// tickAll advances every node once; each Tick must return (see mustReturn).
func (c *asyncCluster) tickAll(t *testing.T, ctx context.Context) {
	t.Helper()
	for _, id := range []string{"node1", "node2", "witness", "laptop1"} {
		mustReturn(t, "Tick on "+id, func() { c.nodes[id].Tick(ctx) })
	}
}

func TestRaftAsyncSend_UnreachablePeerDoesNotThrashElections(t *testing.T) {
	for _, tc := range []struct{ name, blocked string }{
		{"offline learner", "laptop1"},
		{"offline voter", "node2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newAsyncCluster(t, nil)
			c.elect(t)
			time.Sleep(20 * time.Millisecond) // let followers learn the leader
			term0, _, _, _ := c.nodes["node1"].Status()

			for _, tr := range c.tr {
				tr.setBlocked(tc.blocked, true)
			}
			ctx := context.Background()
			for range 120 { // 12 election timeouts
				c.tickAll(t, ctx)
				time.Sleep(5 * time.Millisecond) // pacing only: lets async heartbeats land; not asserted
			}
			term1, lead, _, _ := c.nodes["node1"].Status()
			if !lead || term1 != term0 {
				t.Errorf("leader=%v term %d -> %d, want leadership kept with zero term jumps", lead, term0, term1)
			}
			for id, n := range c.nodes {
				if id == tc.blocked {
					continue
				}
				if tm, _, _, _ := n.Status(); tm != term0 {
					t.Errorf("node %s term = %d, want %d", id, tm, term0)
				}
			}

			c.unblockAll()
			done := make(chan struct{})
			go func() {
				for _, n := range c.nodes {
					_ = n.Close()
				}
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("Close did not return: sender goroutines leaked")
			}
			for id, n := range c.nodes {
				n.senderMu.Lock()
				left := len(n.senders)
				n.senderMu.Unlock()
				if left != 0 {
					t.Errorf("node %s has %d sender queues after Close", id, left)
				}
			}
		})
	}
}

func TestRaftAsyncSend_QueueFullReportsUnreachableWithoutBlocking(t *testing.T) {
	c := newAsyncCluster(t, nil)
	c.elect(t)
	for _, tr := range c.tr {
		tr.setBlocked("laptop1", true)
	}
	c.overflowQueue(t, "node1", "laptop1")
	mustReturn(t, "300 leader ticks with a hung peer", func() {
		for range 300 {
			c.nodes["node1"].Tick(context.Background())
		}
	})
}

// overflowQueue sends to a blocked peer until from's queue for it overflows, and checks that
// from then marks the peer unreachable. Ticks alone don't get there: a leader ticked faster
// than the others answer steps down and stops sending.
func (c *asyncCluster) overflowQueue(t *testing.T, from, to string) {
	t.Helper()
	n, rid := c.nodes[from], c.nodes[to].raftID
	n.mu.Lock()
	peers := map[uint64]PeerConfig{rid: n.peersByID[rid]}
	term := n.rn.Status().GetTerm()
	n.mu.Unlock()
	fill := func() {
		for range peerQueueCap + 2 { // one more may be in the sender's hands
			typ, src, dst, tm := raftpb.MsgHeartbeat, n.raftID, rid, term
			n.enqueueMessages([]*raftpb.Message{{Type: &typ, From: &src, To: &dst, Term: &tm}}, peers, c.tr[from])
		}
	}
	// A send that began before the peer was blocked can still succeed and mark it reachable,
	// so fill again until the mark stays.
	deadline := time.Now().Add(tickGuard)
	for time.Now().Before(deadline) {
		mustReturn(t, "sending to a hung peer", fill)
		time.Sleep(5 * time.Millisecond)
		n.logMu.Lock()
		marked := n.unreachable[rid]
		n.logMu.Unlock()
		if marked {
			return
		}
	}
	t.Fatalf("%s is not marked unreachable although its queue is full", to)
}

func TestRaftLogging_StateChangesAndEdgeTriggeredReachability(t *testing.T) {
	buf := &syncBuf{}
	logger := slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	c := newAsyncCluster(t, logger)
	c.elect(t)
	ctx := context.Background()

	out := buf.String()
	if !strings.Contains(out, "raft campaign started") || !strings.Contains(out, "msg_type=MsgPreVote") {
		t.Errorf("missing campaign log:\n%s", out)
	}
	if !strings.Contains(out, "raft state change") || !strings.Contains(out, "raft_state=StateLeader") ||
		!strings.Contains(out, "leader_id=node1") || !strings.Contains(out, "prev_term=") {
		t.Errorf("missing leader state-change log:\n%s", out)
	}

	for _, tr := range c.tr {
		tr.setBlocked("laptop1", true)
	}
	for range 80 {
		c.tickAll(t, ctx)
		time.Sleep(3 * time.Millisecond)
	}
	c.overflowQueue(t, "node1", "laptop1")
	for _, tr := range c.tr {
		tr.setBlocked("laptop1", false)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(buf.String(), "raft peer recovered") {
		c.tickAll(t, ctx)
		time.Sleep(time.Millisecond)
	}
	out = buf.String()
	if got := strings.Count(out, "raft peer unreachable"); got != 1 {
		t.Errorf("unreachable logs = %d, want exactly 1 (edge-triggered):\n%s", got, out)
	}
	if !strings.Contains(out, "peer=laptop1") || !strings.Contains(out, "peer_role=non_voter") {
		t.Errorf("unreachable log lacks peer/peer_role:\n%s", out)
	}
	if got := strings.Count(out, "raft peer recovered"); got != 1 {
		t.Errorf("recovered logs = %d, want 1:\n%s", got, out)
	}
	if lines := strings.Count(out, "\n"); lines > 12 {
		t.Errorf("%d log lines; expected no per-tick spam:\n%s", lines, out)
	}
}
