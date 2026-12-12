// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

const (
	// HeaderForwardedBy prevents multi-hop peer forwarding loops between nodes.
	HeaderForwardedBy = "X-Nexus-Forwarded-By"
	// HeaderForwardedTo records the owning peer URL when a /v1/vms/{ref} call was forwarded.
	HeaderForwardedTo = "X-Nexus-Forwarded-To"
)

// VMPeerResolver resolves a non-local VM reference (ID or name) to its owning
// cluster peer base URL and provides the authenticated peer HTTP transport.
type VMPeerResolver interface {
	ResolveVMPeerURL(ctx context.Context, vmRef string) (baseURL string, err error)
	SelfID() string
	PeerTransport() http.RoundTripper
}

func vmPeerForwardMiddleware(local http.Handler, svc *app.VMService, fwd VMPeerResolver) http.Handler {
	if fwd == nil {
		return local
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HeaderForwardedBy) != "" {
			local.ServeHTTP(w, r)
			return
		}
		rest, ok := strings.CutPrefix(r.URL.Path, "/v1/vms/")
		if !ok || rest == "" {
			local.ServeHTTP(w, r)
			return
		}
		ref, _, _ := strings.Cut(rest, "/")
		if ref == "" || (ref == "import" && r.Method == http.MethodPost) {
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

		self := strings.TrimSpace(fwd.SelfID())
		if self == "" {
			self = "nexus"
		}
		proxy := &httputil.ReverseProxy{
			Transport:     fwd.PeerTransport(),
			FlushInterval: -1,
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(target)
				pr.Out.URL.Path = pr.In.URL.Path
				pr.Out.URL.RawPath = pr.In.URL.RawPath
				pr.Out.Header.Set(HeaderForwardedBy, self)
			},
			ModifyResponse: func(resp *http.Response) error {
				resp.Header.Set(HeaderForwardedTo, baseURL)
				return nil
			},
			ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, pErr error) {
				writeForwardError(rw, http.StatusBadGateway, "vm peer forward failed", pErr.Error())
			},
		}
		proxy.ServeHTTP(w, r)
	})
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
