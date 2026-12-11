// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"net/http"
	"net/http/httputil"
	"net/url"

	"github.com/Work-Fort/Nexus/internal/infra/consensus"
)

const (
	// HeaderForwardedBy prevents multi-hop forwarding loops between cluster nodes.
	HeaderForwardedBy = "X-Nexus-Forwarded-By"
	// HeaderForwardedTo records the leader target URL when a request was forwarded.
	HeaderForwardedTo = "X-Nexus-Forwarded-To"
)

// LeaderForward proxies mutating cluster requests received by a non-leader follower to the
// current Raft leader's advertised HTTP address. When raftNode is nil, this node is the
// leader, leaderAddr is empty, or HeaderForwardedBy is already set, next serves directly.
func LeaderForward(next http.Handler, raftNode *consensus.RaftNode, transport http.RoundTripper) http.Handler {
	if raftNode == nil {
		return next
	}
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HeaderForwardedBy) != "" {
			next.ServeHTTP(rw, r)
			return
		}
		_, leaderAddr, isLeader := raftNode.LeaderAddr()
		if isLeader || leaderAddr == "" {
			next.ServeHTTP(rw, r)
			return
		}
		target, err := url.Parse(leaderAddr)
		if err != nil || target.Host == "" {
			next.ServeHTTP(rw, r)
			return
		}
		proxy := httputil.NewSingleHostReverseProxy(target)
		if transport != nil {
			proxy.Transport = transport
		}
		origDirector := proxy.Director
		selfID := raftNode.ID()
		proxy.Director = func(req *http.Request) {
			origDirector(req)
			req.Header.Set(HeaderForwardedBy, selfID)
		}
		proxy.ModifyResponse = func(resp *http.Response) error {
			resp.Header.Set(HeaderForwardedTo, leaderAddr)
			return nil
		}
		proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, pErr error) {
			problem(w, http.StatusBadGateway, "leader forward failed", pErr.Error())
		}
		proxy.ServeHTTP(rw, r)
	})
}
