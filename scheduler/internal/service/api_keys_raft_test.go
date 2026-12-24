// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
)

// raftHangGuard is a hang guard, not a timing claim.
const raftHangGuard = time.Minute

func TestServiceAPIKeys_RaftReplication(t *testing.T) {
	tmp := t.TempDir()
	net := consensus.NewInMemNetwork()
	peers := []consensus.PeerConfig{
		{ID: "node-a", Role: consensus.RoleVoter},
		{ID: "node-b", Role: consensus.RoleVoter},
	}

	rnA, err := consensus.NewRaftNode(consensus.RaftConfig{
		ID:            "node-a",
		Role:          consensus.RoleVoter,
		Peers:         peers,
		DBPath:        filepath.Join(tmp, "raft-a.db"),
		Transport:     net.TransportFor("node-a"),
		UseClusterFSM: true,
	})
	if err != nil {
		t.Fatalf("NewRaftNode node-a: %v", err)
	}
	defer func() { _ = rnA.Close() }()

	rnB, err := consensus.NewRaftNode(consensus.RaftConfig{
		ID:            "node-b",
		Role:          consensus.RoleVoter,
		Peers:         peers,
		DBPath:        filepath.Join(tmp, "raft-b.db"),
		Transport:     net.TransportFor("node-b"),
		UseClusterFSM: true,
	})
	if err != nil {
		t.Fatalf("NewRaftNode node-b: %v", err)
	}
	defer func() { _ = rnB.Close() }()

	net.Register(rnA)
	net.Register(rnB)

	// raftHangGuard bounds the test only against a hang: how long the steps take depends on
	// the machine's load (a 5 s bound failed in a loaded full-suite run).
	ctx, cancel := context.WithTimeout(context.Background(), raftHangGuard)
	defer cancel()
	won, err := rnA.StartElection(ctx)
	if err != nil || !won {
		t.Fatalf("node-a StartElection: won=%v err=%v", won, err)
	}

	// Drive Raft ticks so replication completes across the 2-node cluster. They start only
	// once node-a leads: the in-memory transport runs the election synchronously, and ticks
	// running before it let node-b's own election timer fire first and make node-b the leader.
	tickCtx, cancelTicks := context.WithCancel(context.Background())
	defer cancelTicks()
	go func() {
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-tickCtx.Done():
				return
			case <-ticker.C:
				rnA.Tick(tickCtx)
				rnB.Tick(tickCtx)
			}
		}
	}()

	svcA := newTestServicePhase62(t, func(d *Deps) { d.Raft = rnA })
	svcB := newTestServicePhase62(t, func(d *Deps) { d.Raft = rnB })

	// Mint key on leader node-a -> replicated to node-b's ClusterFSM.
	issued, err := svcA.CreateAPIKey(ctx, "agent-build", time.Hour)
	if err != nil {
		t.Fatalf("CreateAPIKey on leader: %v", err)
	}

	// Poll for the follower to apply, then verify node-b validates & lists the key.
	deadline := time.Now().Add(raftHangGuard)
	for {
		p, err := svcB.ValidateAPIKey(ctx, issued.Token)
		if err == nil {
			if p.Subject != "agent-build" || p.AuthMethod != "apikey" {
				t.Fatalf("peer principal = %+v", p)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("follower failed to validate replicated key before deadline: %v", err)
		}
		time.Sleep(15 * time.Millisecond)
	}

	peerKeys, err := svcB.ListAPIKeys(ctx)
	if err != nil || len(peerKeys) != 1 || peerKeys[0].ID != issued.ID {
		t.Fatalf("follower ListAPIKeys = (%+v, %v)", peerKeys, err)
	}

	// Revoke on leader -> replicated revocation rejects key on follower.
	if err := svcA.RevokeAPIKey(ctx, issued.ID); err != nil {
		t.Fatalf("RevokeAPIKey on leader: %v", err)
	}
	deadline = time.Now().Add(raftHangGuard)
	for {
		_, err := svcB.ValidateAPIKey(ctx, issued.Token)
		if errors.Is(err, auth.ErrInvalidAPIKey) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("follower did not observe replicated revocation before deadline (last err=%v)", err)
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Register a client-generated key fingerprint on leader -> replicated & validated on follower.
	clientTok, clientHash, err := auth.GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	reg, err := svcA.RegisterAPIKey(ctx, "agent-client", clientHash, time.Hour)
	if err != nil {
		t.Fatalf("RegisterAPIKey on leader: %v", err)
	}
	if _, err := svcA.RegisterAPIKey(ctx, "agent-client-2", clientHash, time.Hour); !errors.Is(err, rootdomain.ErrAlreadyExists) {
		t.Fatalf("duplicate Raft RegisterAPIKey = %v, want ErrAlreadyExists", err)
	}
	deadline = time.Now().Add(raftHangGuard)
	for {
		p, err := svcB.ValidateAPIKey(ctx, clientTok)
		if err == nil {
			if p.Subject != "agent-client" {
				t.Fatalf("client principal = %+v", p)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("follower did not validate registered fingerprint key before deadline: %v", err)
		}
		time.Sleep(15 * time.Millisecond)
	}
	if err := svcA.RevokeAPIKey(ctx, reg.ID); err != nil {
		t.Fatalf("RevokeAPIKey registered key: %v", err)
	}
	deadline = time.Now().Add(raftHangGuard)
	for {
		_, err := svcB.ValidateAPIKey(ctx, clientTok)
		if errors.Is(err, auth.ErrInvalidAPIKey) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("follower did not observe revocation of registered key (err=%v)", err)
		}
		time.Sleep(15 * time.Millisecond)
	}
}
