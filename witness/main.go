// SPDX-License-Identifier: Apache-2.0

// Command nexus-witness runs a lightweight non-leading Raft witness voter daemon on an Ethernet
// gateway host so a two-node permanent cluster retains quorum without executing workloads.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
)

// Version is overridden at link time via -ldflags "-X main.Version=...".
var Version = "dev"

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envIntOr(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

func parsePeers(raw string) ([]consensus.PeerConfig, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var out []consensus.PeerConfig
	seenIDs := map[uint64]string{}
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		parts := strings.Split(entry, "=")
		if len(parts) < 2 || len(parts) > 4 {
			return nil, fmt.Errorf("invalid peer %q (expected id=addr[=role[=raft_id]])", entry)
		}
		id := strings.TrimSpace(parts[0])
		role := consensus.RoleVoter
		if len(parts) >= 3 && parts[2] != "" {
			role = consensus.NodeRole(parts[2])
			switch role {
			case consensus.RoleVoter, consensus.RoleWitness, consensus.RoleNonVoter:
			default:
				return nil, fmt.Errorf("invalid peer role %q for %s", role, parts[0])
			}
		}
		var raftID uint64
		if len(parts) == 4 && strings.TrimSpace(parts[3]) != "" {
			v, err := strconv.ParseUint(strings.TrimSpace(parts[3]), 10, 64)
			if err != nil || v == 0 {
				return nil, fmt.Errorf("invalid raft_id %q for %s (expected a positive integer)", parts[3], id)
			}
			if prev, dup := seenIDs[v]; dup && prev != id {
				return nil, fmt.Errorf("raft_id %d is used by both %s and %s", v, prev, id)
			}
			seenIDs[v] = id
			raftID = v
		}
		out = append(out, consensus.PeerConfig{
			ID:     id,
			Addr:   strings.TrimRight(strings.TrimSpace(parts[1]), "/"),
			Role:   role,
			RaftID: raftID,
		})
	}
	return out, nil
}

func newWitnessServer(id, dataDir, peersRaw string) (*consensus.RaftNode, http.Handler, error) {
	node, handler, _, err := newWitnessServerWithAuth(id, dataDir, peersRaw, auth.MTLSConfig{}, "")
	return node, handler, err
}

func newWitnessServerWithTLS(id, dataDir, peersRaw string, tlsCfg auth.MTLSConfig) (*consensus.RaftNode, http.Handler, *tls.Config, error) {
	return newWitnessServerWithAuth(id, dataDir, peersRaw, tlsCfg, "")
}

func newWitnessServerWithAuth(id, dataDir, peersRaw string, tlsCfg auth.MTLSConfig, peerToken string, logger ...*slog.Logger) (*consensus.RaftNode, http.Handler, *tls.Config, error) {
	node, handler, serverTLS, _, err := newWitnessServerFull(id, dataDir, peersRaw, tlsCfg, peerToken, logger...)
	return node, handler, serverTLS, err
}

// newWitnessServerFull is newWitnessServerWithAuth also returning the authenticated peer client.
func newWitnessServerFull(id, dataDir, peersRaw string, tlsCfg auth.MTLSConfig, peerToken string, logger ...*slog.Logger) (*consensus.RaftNode, http.Handler, *tls.Config, *http.Client, error) {
	peers, err := parsePeers(peersRaw)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	var dbPath string
	if dataDir != "" {
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			return nil, nil, nil, nil, fmt.Errorf("create data dir %s: %w", dataDir, err)
		}
		dbPath = filepath.Join(dataDir, "raft-witness.db")
	}

	var serverTLS *tls.Config
	httpTr := &http.Transport{}
	if tlsCfg.Enabled {
		st, err := auth.ServerTLSConfig(tlsCfg)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("init witness server tls: %w", err)
		}
		ct, err := auth.ClientTLSConfig(tlsCfg)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("init witness client tls: %w", err)
		}
		serverTLS = st
		httpTr.TLSClientConfig = ct
	}

	var outRT http.RoundTripper = httpTr
	peerTok := strings.TrimSpace(peerToken)
	outRT = auth.NewPeerTokenTransport(outRT, peerTok)

	peerClient := &http.Client{Timeout: 5 * time.Second, Transport: outRT}
	var raftLog *slog.Logger
	if len(logger) > 0 {
		raftLog = logger[0]
	}
	node, err := consensus.NewRaftNode(consensus.RaftConfig{
		AsyncSend:     true,
		Logger:        raftLog,
		ID:            id,
		Role:          consensus.RoleWitness,
		Peers:         peers,
		DBPath:        dbPath,
		UseClusterFSM: true,
		Transport: &consensus.HTTPTransport{
			Client: peerClient,
		},
	})
	if err != nil {
		return nil, nil, nil, nil, err
	}
	handler := witnessHandler(node)
	if peerTok != "" || tlsCfg.Enabled {
		handler = auth.Middleware(auth.MiddlewareConfig{
			MTLS:        tlsCfg,
			PeerToken:   peerTok,
			RequireAuth: true,
		}, handler)
	}
	return node, handler, serverTLS, peerClient, nil
}

// witnessHandler serves the Raft RPC endpoints plus GET /metrics with the nexus_raft_* metrics.
func witnessHandler(node *consensus.RaftNode) http.Handler {
	reg := prometheus.NewRegistry()
	reg.MustRegister(consensus.NewPrometheusCollector(node))
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	mux.Handle("/", node.Handler())
	return mux
}

func main() {
	id := flag.String("id", envOr("NEXUS_WITNESS_ID", "witness"), "Witness node identifier (env: NEXUS_WITNESS_ID)")
	listen := flag.String("listen", envOr("NEXUS_WITNESS_LISTEN", "0.0.0.0:8379"), "HTTP listen address (env: NEXUS_WITNESS_LISTEN)")
	dataDir := flag.String("data-dir", envOr("NEXUS_WITNESS_DATA_DIR", "/var/lib/nexus-witness"), "Raft state directory (env: NEXUS_WITNESS_DATA_DIR)")
	peersRaw := flag.String("peers", envOr("NEXUS_WITNESS_PEERS", ""), "Comma-separated id=http://host:port[=role[=raft_id]] entries (env: NEXUS_WITNESS_PEERS)")
	tickMS := flag.Int("tick-ms", envIntOr("NEXUS_WITNESS_TICK_MS", 100), "Raft tick interval in milliseconds (env: NEXUS_WITNESS_TICK_MS)")
	tlsCA := flag.String("tls-ca", envOr("NEXUS_WITNESS_TLS_CA", ""), "mTLS CA certificate path (env: NEXUS_WITNESS_TLS_CA)")
	tlsCert := flag.String("tls-cert", envOr("NEXUS_WITNESS_TLS_CERT", ""), "mTLS server/client certificate path (env: NEXUS_WITNESS_TLS_CERT)")
	tlsKey := flag.String("tls-key", envOr("NEXUS_WITNESS_TLS_KEY", ""), "mTLS private key path (env: NEXUS_WITNESS_TLS_KEY)")
	peerToken := flag.String("peer-token", envOr("NEXUS_WITNESS_PEER_TOKEN", ""), "Shared peer bearer token (env: NEXUS_WITNESS_PEER_TOKEN)")
	peerTokenFile := flag.String("peer-token-file", envOr("NEXUS_WITNESS_PEER_TOKEN_FILE", ""), "Path to file containing shared peer token (env: NEXUS_WITNESS_PEER_TOKEN_FILE)")
	showVersion := flag.Bool("version", false, "Print nexus-witness version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("nexus-witness %s\n", Version)
		return
	}
	if *tickMS <= 0 {
		*tickMS = 100
	}

	var tlsCfg auth.MTLSConfig
	if *tlsCA != "" || *tlsCert != "" || *tlsKey != "" {
		tlsCfg = auth.MTLSConfig{
			Enabled:           true,
			CAFile:            *tlsCA,
			CertFile:          *tlsCert,
			KeyFile:           *tlsKey,
			RequireClientCert: true,
		}
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	resolvedPeerToken := strings.TrimSpace(*peerToken)
	if f := strings.TrimSpace(*peerTokenFile); f != "" {
		tok, err := auth.LoadPeerTokenFile(f)
		if err != nil {
			log.Error("load nexus-witness peer token", "err", err)
			os.Exit(1)
		}
		resolvedPeerToken = tok
	}

	node, handler, serverTLS, peerClient, err := newWitnessServerFull(*id, *dataDir, *peersRaw, tlsCfg, resolvedPeerToken, log)
	if err != nil {
		log.Error("init nexus-witness", "err", err)
		os.Exit(1)
	}
	defer func() { _ = node.Close() }()

	srv := &http.Server{
		Addr:              *listen,
		Handler:           handler,
		TLSConfig:         serverTLS,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	go func() {
		ticker := time.NewTicker(time.Duration(*tickMS) * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				node.Tick(ctx)
			}
		}
	}()

	// Record that this replica applies the remote-device ownership ops, so the cluster's
	// remote-device cutover can see it.
	go node.RunCapabilityRecorder(ctx, peerClient, consensus.RemoteDeviceOwnershipCapability, 5*time.Second)

	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
	}()

	log.Info("starting nexus-witness", "version", Version, "id", *id, "listen", *listen, "role", consensus.RoleWitness, "tick_ms", *tickMS, "mtls", tlsCfg.Enabled, "peer_token", resolvedPeerToken != "")
	var listenErr error
	if serverTLS != nil {
		listenErr = srv.ListenAndServeTLS("", "")
	} else {
		listenErr = srv.ListenAndServe()
	}
	if listenErr != nil && !errors.Is(listenErr, http.ErrServerClosed) {
		log.Error("nexus-witness server failed", "err", listenErr)
		os.Exit(1)
	}
}
