// SPDX-License-Identifier: Apache-2.0
package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/internal/infra/transport"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// DefaultLinkHealthInterval is how often a node probes its RDMA ports and exchanges gossip
// with its peers when no interval is configured.
const DefaultLinkHealthInterval = 15 * time.Second

// linkHealthMaxAge is how old a node's RDMA observation may get, in probe intervals, before
// its RDMA links count as down (the node undocked or stopped answering).
const linkHealthStaleIntervals = 4

// gossipPeerTimeout bounds one gossip exchange with one peer.
const gossipPeerTimeout = 5 * time.Second

func (s *Service) now() time.Time {
	if s.cfg.Now != nil {
		return s.cfg.Now()
	}
	return time.Now()
}

func (s *Service) linkHealthInterval() time.Duration {
	if s.nodeCtrl.linkHealthInterval > 0 {
		return s.nodeCtrl.linkHealthInterval
	}
	return DefaultLinkHealthInterval
}

// linkHealthMaxAge is the age after which an RDMA observation is stale.
func (s *Service) linkHealthMaxAge() time.Duration {
	return linkHealthStaleIntervals * s.linkHealthInterval()
}

// PublishRDMALinkHealth probes this node's RDMA ports (ibv_devinfo only: the probe never reads
// debugfs and never loads or unloads modules) and publishes the result through gossip. A failed
// probe is published too: every RDMA link of this node then counts as down.
func (s *Service) PublishRDMALinkHealth(ctx context.Context) (domain.NodeRDMAObservation, error) {
	nc := s.nodeCtrl
	if nc.rdmaMon == nil {
		return domain.NodeRDMAObservation{}, fmt.Errorf("rdma monitor is not enabled: %w", rootdomain.ErrValidation)
	}
	ports, err := nc.rdmaMon.ProbePorts(ctx)
	now := s.now().UTC()
	obs := domain.RDMAObservationFromPorts(nc.nodeName, now, ports, err)
	if serr := nc.gossip.Set(domain.RDMALinkHealthKey(nc.nodeName), obs, now.UnixMilli(), nc.nodeName); serr != nil {
		return obs, serr
	}
	return obs, err
}

// RDMAObservations is every node's last published RDMA port observation, by node name.
func (s *Service) RDMAObservations() map[string]domain.NodeRDMAObservation {
	return rdmaObservations(s.nodeCtrl.gossip)
}

func rdmaObservations(g *consensus.ObservationalStore) map[string]domain.NodeRDMAObservation {
	out := map[string]domain.NodeRDMAObservation{}
	if g == nil {
		return out
	}
	for key, rec := range g.Snapshot().Entries {
		node, ok := domain.NodeFromRDMALinkHealthKey(key)
		if !ok {
			continue
		}
		var obs domain.NodeRDMAObservation
		if json.Unmarshal(rec.Value, &obs) != nil {
			continue
		}
		if obs.Node == "" {
			obs.Node = node
		}
		out[node] = obs
	}
	return out
}

// EffectiveLinks overlays the live RDMA observations onto pairs (domain.OverlayLinkHealth).
func (s *Service) EffectiveLinks(pairs []domain.ClusterPair) []domain.ClusterPair {
	return domain.OverlayLinkHealth(pairs, s.RDMAObservations(), s.now(), s.linkHealthMaxAge())
}

// EffectiveClusterLinks is the configured link graph with live RDMA health overlaid, each pair
// with its total rate filled in, for the views.
func (s *Service) EffectiveClusterLinks(ctx context.Context) []domain.ClusterPair {
	pairs := s.EffectiveLinks(s.activeClusterLinks(ctx))
	for i := range pairs {
		total := domain.PairRateOf(pairs[i])
		pairs[i].Total = &total
	}
	return pairs
}

// ExchangeGossip pushes this node's gossip state to every peer and merges what each answers
// (POST /v1/gossip/merge), so every node converges on every node's observations. The peers are
// those of peers.list and of the peer endpoint pool (consensus-only peers included). A peer the
// endpoint pool knows is reached through it, so an undocked node whose primary (USB4) URL is dead
// still gossips over its fallback URLs; other peers through their configured URL. Each peer is
// given gossipPeerTimeout; a peer that does not answer is skipped until the next round.
func (s *Service) ExchangeGossip(ctx context.Context) (reached int) {
	g := s.nodeCtrl.gossip
	if g == nil {
		return 0
	}
	s.nodeCtrl.mu.RLock()
	pool := s.nodeCtrl.peerPool
	self := s.nodeCtrl.nodeName
	raftNode := s.nodeCtrl.raft
	s.nodeCtrl.mu.RUnlock()
	var removed map[string]bool
	if raftNode != nil {
		removed = raftNode.RemovedNodes()
	}
	seen := map[string]bool{}
	for n := range s.peerURLs {
		seen[n] = true
	}
	if pool != nil {
		for _, n := range pool.Peers() {
			seen[n] = true
		}
	}
	names := make([]string, 0, len(seen))
	for n := range seen {
		if n != "" && n != self && !removed[n] {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		if err := s.exchangeGossipWith(ctx, pool, name); err != nil {
			s.log.Debug("gossip exchange failed", "peer", name, "error", errText(err))
			continue
		}
		reached++
	}
	return reached
}

func (s *Service) exchangeGossipWith(ctx context.Context, pool *transport.EndpointPool, name string) error {
	body, err := json.Marshal(s.nodeCtrl.gossip.Snapshot())
	if err != nil {
		return err
	}
	c, cancel := context.WithTimeout(ctx, gossipPeerTimeout)
	defer cancel()
	var resp *http.Response
	if pool != nil && pool.Known(name) {
		resp, _, err = pool.Do(c, s.peerHTTP, name, http.MethodPost, "/v1/gossip/merge", body, "application/json")
	} else {
		base, ok := s.peerURLs[name]
		if !ok {
			return fmt.Errorf("no URL for peer %q", name)
		}
		var req *http.Request
		req, err = http.NewRequestWithContext(c, http.MethodPost, strings.TrimRight(base, "/")+"/v1/gossip/merge", bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err = s.peerHTTP.Do(req)
	}
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("gossip merge: %s", resp.Status)
	}
	var snap consensus.GossipSnapshot
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&snap); err != nil {
		return err
	}
	s.nodeCtrl.gossip.Merge(snap)
	return nil
}

// LinkHealthRound is one round of the link-health loop: probe and publish this node's RDMA
// ports (when RDMA is enabled), then exchange gossip with the peers.
func (s *Service) LinkHealthRound(ctx context.Context) {
	if s.nodeCtrl.rdmaMon != nil {
		if _, err := s.PublishRDMALinkHealth(ctx); err != nil {
			s.log.Debug("rdma link health probe failed", "node", s.nodeCtrl.nodeName, "error", errText(err))
		}
	}
	s.ExchangeGossip(ctx)
}

// RunLinkHealthGossip runs LinkHealthRound every link-health interval until ctx ends.
func (s *Service) RunLinkHealthGossip(ctx context.Context) {
	s.LinkHealthRound(ctx)
	t := time.NewTicker(s.linkHealthInterval())
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.LinkHealthRound(ctx)
		}
	}
}

// resolveGangTransport fills in the transport fields a gang spec leaves empty from the live,
// health-overlaid link graph (domain.ResolveGangLinks).
func (s *Service) resolveGangTransport(ctx context.Context, spec domain.RDMAGangSpec) (domain.RDMAGangSpec, error) {
	needs := false
	for _, r := range spec.Ranks {
		if strings.TrimSpace(r.LinkAddress) == "" || (strings.TrimSpace(r.RDMAPCIAddr) == "" && strings.TrimSpace(r.RDMANodeGUID) == "" && strings.TrimSpace(r.IBDevOverride) == "") {
			needs = true
			break
		}
	}
	if !needs {
		return spec, nil
	}
	resolved, _, err := domain.ResolveGangLinks(spec, s.EffectiveLinks(s.activeClusterLinks(ctx)))
	return resolved, err
}
