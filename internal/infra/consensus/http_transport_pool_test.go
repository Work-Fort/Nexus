// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/transport"
	"go.etcd.io/raft/v3/raftpb"
)

func newRaftSink(hits *int32) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(hits, 1)
		w.WriteHeader(http.StatusNoContent)
	}))
}

func TestHTTPTransportSendDialsPeerAddrWhenPoolDiffers(t *testing.T) {
	var poolHits, addrHits int32
	poolSrv, addrSrv := newRaftSink(&poolHits), newRaftSink(&addrHits)
	defer poolSrv.Close()
	defer addrSrv.Close()
	h := &HTTPTransport{Pool: transport.NewEndpointPool(map[string][]string{"b": {poolSrv.URL}})}
	err := h.Send(context.Background(), PeerConfig{ID: "b", Addr: addrSrv.URL}, &raftpb.Message{})
	if err != nil {
		t.Fatal(err)
	}
	if addrHits != 1 || poolHits != 0 {
		t.Fatalf("addrHits=%d poolHits=%d", addrHits, poolHits)
	}
}

func TestHTTPTransportSendUsesPoolFailoverWhenAddrMatches(t *testing.T) {
	var primaryHits, fbHits int32
	fb := newRaftSink(&fbHits)
	defer fb.Close()
	primary := newRaftSink(&primaryHits)
	primaryURL := primary.URL
	primary.Close() // primary down: pool must fail over
	h := &HTTPTransport{Pool: transport.NewEndpointPool(map[string][]string{"b": {primaryURL, fb.URL}})}
	err := h.Send(context.Background(), PeerConfig{ID: "b", Addr: primaryURL}, &raftpb.Message{})
	if err != nil {
		t.Fatal(err)
	}
	if fbHits != 1 {
		t.Fatalf("fbHits=%d", fbHits)
	}
}
