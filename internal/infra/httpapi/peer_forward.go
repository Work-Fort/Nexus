// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/vmguard"
)

const (
	// HeaderForwardedBy prevents multi-hop peer forwarding loops between nodes.
	HeaderForwardedBy = "X-Nexus-Forwarded-By"
	// HeaderForwardedTo records the owning peer URL when a /v1/vms/{ref} call was forwarded.
	HeaderForwardedTo = "X-Nexus-Forwarded-To"
	// HeaderVia mirrors the scheduler peer-proxy loop-guard header so peer proxying never recurses.
	HeaderVia = "X-Nexus-Via"

	vmPeerListTimeout = 2 * time.Second
)

// VMPeerResolver resolves a non-local VM reference (ID or name) to its owning
// cluster peer base URL and provides the authenticated peer HTTP transport.
type VMPeerResolver interface {
	ResolveVMPeerURL(ctx context.Context, vmRef string) (baseURL string, err error)
	SelfID() string
	PeerTransport() http.RoundTripper
}

// VMPeerLister is an optional extension of VMPeerResolver that enumerates known
// peers and fetches their raw GET /v1/vms JSON response for cluster list aggregation.
type VMPeerLister interface {
	Peers() []string
	FetchPeerVMs(ctx context.Context, peer, rawQuery string) ([]byte, int, error)
}

func vmPeerForwardMiddleware(local http.Handler, svc *app.VMService, fwd VMPeerResolver) http.Handler {
	if fwd == nil {
		return local
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HeaderForwardedBy) != "" || r.Header.Get(HeaderVia) != "" {
			local.ServeHTTP(w, r)
			return
		}
		rest, ok := strings.CutPrefix(r.URL.Path, "/v1/vms/")
		if !ok {
			// Conditional cleanup of a VM runs on the VM's node too.
			if krest, kok := strings.CutPrefix(r.URL.Path, "/v1/keyed/vms/"); kok && r.Method == http.MethodPost {
				if kref, tail, _ := strings.Cut(krest, "/"); kref != "" && tail == "conditional-delete" {
					rest, ok = kref+"/conditional-delete", true
				}
			}
		}
		if !ok || rest == "" {
			local.ServeHTTP(w, r)
			return
		}
		ref, action, _ := strings.Cut(rest, "/")
		if ref == "" || (ref == "import" && r.Method == http.MethodPost) || (ref == "events" && rest == "events") {
			local.ServeHTTP(w, r)
			return
		}
		if _, err := svc.GetVM(r.Context(), ref); err == nil {
			local.ServeHTTP(w, r)
			return
		} else if !errors.Is(err, domain.ErrNotFound) {
			local.ServeHTTP(w, r)
			return
		}

		baseURL, err := fwd.ResolveVMPeerURL(r.Context(), ref)
		if err != nil {
			writeForwardError(w, http.StatusBadGateway, "vm peer unreachable", err.Error())
			return
		}
		if baseURL == "" {
			local.ServeHTTP(w, r)
			return
		}
		target, err := url.Parse(baseURL)
		if err != nil || target.Host == "" {
			writeForwardError(w, http.StatusBadGateway, "invalid vm peer url", baseURL)
			return
		}

		// Only this host can compare a browser's Origin with the host it called,
		// so it does, and the peer gets none.
		execStream := action == "exec/stream" && (r.Method == http.MethodGet || r.Method == http.MethodHead)
		if execStream && !sameOrigin(r) {
			refuseOrigin(w)
			return
		}

		self := strings.TrimSpace(fwd.SelfID())
		if self == "" {
			self = "nexus"
		}
		// The peer trusts this host and can't know the caller, so the caller's
		// VM scopes are applied here.
		caller := vmguard.Caller{ImagePull: svc.ImagePullAuthorizer()}
		principal, appPol := svc.CallerPolicy(r.Context())
		caller.Principal, caller.Policy = principal, auth.EngineOf(appPol)
		pass, refusal := vmguard.Authorize(r, caller,
			vmguard.Peer{URL: baseURL, Transport: fwd.PeerTransport(), Self: self}, r.URL.Path)
		if refusal != nil {
			writeForwardError(w, refusal.Status, refusal.Title, refusal.Detail)
			return
		}
		preview := auth.IsVMPreviewPath(r.URL.Path)
		if preview {
			clearDeadlines(w) // as on the VM's node, see handleVMPreview
		}
		proxy := &httputil.ReverseProxy{
			Transport:     fwd.PeerTransport(),
			FlushInterval: -1,
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(target)
				pr.Out.URL.Path = pr.In.URL.Path
				pr.Out.URL.RawPath = pr.In.URL.RawPath
				pr.Out.Header.Set(HeaderForwardedBy, self)
				if execStream || preview {
					pr.Out.Header.Del("Origin")
				}
				if preview {
					pr.Out.URL.RawQuery = pr.In.URL.RawQuery // the VM's own, passed on as it is
				}
				pass.Rewrite(pr.Out)
			},
			ModifyResponse: func(resp *http.Response) error {
				resp.Header.Set(HeaderForwardedTo, baseURL)
				// The peer's event stream or WebSocket may outlive this node's write timeout too.
				if resp.StatusCode == http.StatusSwitchingProtocols || strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
					clearWriteDeadline(w)
				}
				return pass.ModifyResponse(resp)
			},
			ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, pErr error) {
				writeForwardError(rw, http.StatusBadGateway, "vm peer forward failed", pErr.Error())
			},
		}
		// On HTTP/1 the server closes the request body once the response starts.
		// The transport may still be checking that body for EOF when a fast peer
		// answers, and would then drop the peer connection mid-response.
		_ = http.NewResponseController(w).EnableFullDuplex()
		proxy.ServeHTTP(w, r)
	})
}

func vmListAggregateMiddleware(local http.Handler, svc *app.VMService, fwd VMPeerResolver) http.Handler {
	if fwd == nil {
		return local
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/vms" {
			local.ServeHTTP(w, r)
			return
		}
		if r.Header.Get(HeaderForwardedBy) != "" || r.Header.Get(HeaderVia) != "" {
			local.ServeHTTP(w, r)
			return
		}
		lister, ok := fwd.(VMPeerLister)
		if !ok {
			local.ServeHTTP(w, r)
			return
		}

		q := r.URL.Query()
		wantNodeID := strings.TrimSpace(q.Get("node_id"))
		selfID := strings.TrimSpace(fwd.SelfID())
		if wantNodeID != "" && selfID != "" && wantNodeID == selfID {
			local.ServeHTTP(w, r)
			return
		}

		peers := lister.Peers()
		targetPeers := make([]string, 0, len(peers))
		seenPeers := make(map[string]bool, len(peers))
		for _, peer := range peers {
			peer = strings.TrimSpace(peer)
			if peer == "" || peer == selfID || seenPeers[peer] {
				continue
			}
			if wantNodeID != "" && peer != wantNodeID {
				continue
			}
			seenPeers[peer] = true
			targetPeers = append(targetPeers, peer)
		}
		if len(targetPeers) == 0 {
			local.ServeHTTP(w, r)
			return
		}
		sort.Strings(targetPeers)

		onlyHardware, _ := strconv.ParseBool(q.Get("hardware")) // invalid: list everything
		localVMs, err := svc.ListVMs(r.Context(), domain.VMFilter{
			NodeID:   wantNodeID,
			Tags:     q["tag"],
			TagMatch: q.Get("tag_match"),
		})
		if err != nil {
			local.ServeHTTP(w, r)
			return
		}

		peerQueryValues := cloneQueryWithoutNodeID(q)
		peerQuery := peerQueryValues.Encode()

		peerCtx, cancel := context.WithTimeout(r.Context(), vmPeerListTimeout)
		defer cancel()

		peerResults := make([][]vmResponse, len(targetPeers))
		var wg sync.WaitGroup
		for i, peer := range targetPeers {
			wg.Add(1)
			go func(idx int, p string) {
				defer wg.Done()
				body, status, fetchErr := lister.FetchPeerVMs(peerCtx, p, peerQuery)
				if fetchErr != nil || status != http.StatusOK || len(body) == 0 {
					return
				}
				var items []vmResponse
				if err := json.Unmarshal(body, &items); err != nil {
					return
				}
				peerResults[idx] = items
			}(i, peer)
		}
		wg.Wait()

		secrets := svc.SecretAccess(r.Context())
		merged := make([]vmResponse, 0, len(localVMs))
		seenID := make(map[string]bool, len(localVMs))
		for _, vm := range localVMs {
			item := vmToResponse(svc, vm)
			if item.NodeID == "" && selfID != "" {
				item.NodeID = selfID
			}
			if wantNodeID != "" && item.NodeID != wantNodeID {
				continue
			}
			// Peers get hardware=true in their query and filter themselves.
			if onlyHardware && item.Hardware == nil {
				continue
			}
			seenID[item.ID] = true
			merged = append(merged, item)
		}
		for i, peer := range targetPeers {
			for _, item := range peerResults[i] {
				if item.NodeID == "" {
					item.NodeID = peer
				}
				if wantNodeID != "" && item.NodeID != wantNodeID {
					continue
				}
				if item.ID != "" && seenID[item.ID] {
					continue
				}
				if item.ID != "" {
					seenID[item.ID] = true
				}
				if !secrets.Allows(item.Owner, item.Tags) {
					item.Env = nil
				}
				merged = append(merged, item)
			}
		}

		sort.SliceStable(merged, func(i, j int) bool {
			ti, okI := parseVMTimestamp(merged[i].CreatedAt)
			tj, okJ := parseVMTimestamp(merged[j].CreatedAt)
			switch {
			case okI && okJ && !ti.Equal(tj):
				return ti.After(tj)
			case merged[i].CreatedAt != merged[j].CreatedAt:
				return merged[i].CreatedAt > merged[j].CreatedAt
			default:
				return merged[i].ID < merged[j].ID
			}
		})

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(merged)
	})
}

func cloneQueryWithoutNodeID(q url.Values) url.Values {
	out := make(url.Values, len(q))
	for k, vals := range q {
		if k == "node_id" {
			continue
		}
		cp := make([]string, len(vals))
		copy(cp, vals)
		out[k] = cp
	}
	return out
}

func parseVMTimestamp(raw string) (time.Time, bool) {
	if raw == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t, true
	}
	return time.Time{}, false
}

func writeForwardError(w http.ResponseWriter, status int, title, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"title":  title,
		"status": status,
		"detail": detail,
	})
}
