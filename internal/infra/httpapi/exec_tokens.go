// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/log"
	"github.com/danielgtaylor/huma/v2"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/vmguard"
)

// Exec tokens. The contract is "Exec tokens" in Proto's nexus/v1/vm_api.proto.

const (
	// noStore keeps an answer that carries a token out of caches.
	noStore = "no-store"

	// peerExecTokenPrefix is where a host sends a request made with an exec
	// token it doesn't know, for the VM's own host to decide. It is a path of
	// its own because a host that doesn't know exec tokens would ignore the
	// token, and serve the request with the rights of the sending host.
	peerExecTokenPrefix = "/v1/peer/exec-token"
	// headerExecTokenChecked marks an answer of a host that knows exec tokens.
	headerExecTokenChecked = "X-Nexus-Exec-Token-Checked"
)

// execTokenGrantBody is workfort.nexus.v1.ExecTokenGrant.
type execTokenGrantBody struct {
	ID        string `json:"id" doc:"ID to revoke the token by; not secret"`
	VMID      string `json:"vm_id"`
	Token     string `json:"token" doc:"The token, a secret that is never shown again: send it as Authorization: Bearer"`
	ExpiresAt string `json:"expires_at" doc:"RFC 3339, UTC"`
}

func execTokenGrantToBody(g *domain.ExecTokenGrant) *execTokenGrantBody {
	return &execTokenGrantBody{ID: g.ID, VMID: g.VMID, Token: g.Token, ExpiresAt: g.ExpiresAt.UTC().Format(time.RFC3339Nano)}
}

// checkExecTokenFields checks the exec token fields of a keyed create.
func checkExecTokenFields(in *CreateVMInput) error {
	if in.Body.ExecTokenTTLSec != nil && !in.Body.ExecToken {
		return newCodedError(http.StatusBadRequest, "validation", "exec_token_ttl_sec needs exec_token")
	}
	if err := app.ValidateExecTokenTTL(in.Body.ExecTokenTTLSec); err != nil {
		return newCodedError(http.StatusBadRequest, "validation", err.Error())
	}
	return nil
}

// ExecTokensInput is a request about all exec tokens of a VM.
type ExecTokensInput struct {
	ID     string `path:"id" doc:"VM ID; a name is not accepted"`
	Caller string `header:"X-Nexus-Exec-Token-Caller" hidden:"true"`
}

// CreateExecTokenInput is workfort.nexus.v1.CreateExecTokenRequest.
type CreateExecTokenInput struct {
	ExecTokensInput
	Body struct {
		TTLSec *int32 `json:"ttl_sec,omitempty" doc:"Lifetime from now, at most what is left of the VM's max_duration_sec, which is also the default"`
	}
}

// ExecTokenOutput is workfort.nexus.v1.ExecTokenGrant.
type ExecTokenOutput struct {
	CacheControl string `header:"Cache-Control"`
	Body         *execTokenGrantBody
}

// RevokeExecTokenInput is a request about one exec token.
type RevokeExecTokenInput struct {
	ExecTokensInput
	TokenID string `path:"token_id"`
}

// withCaller attaches what a forwarding host said about the caller.
func (in *ExecTokensInput) withCaller(ctx context.Context) (context.Context, error) {
	if in.Caller == "" {
		return ctx, nil
	}
	var c domain.ExecTokenCaller
	if err := json.Unmarshal([]byte(in.Caller), &c); err != nil {
		return nil, newCodedError(http.StatusBadRequest, "validation", "invalid "+vmguard.HeaderExecTokenCaller+" header")
	}
	return domain.WithExecTokenCaller(ctx, c), nil
}

func registerExecTokenRoutes(api huma.API, svc *app.VMService) {
	huma.Register(api, huma.Operation{
		OperationID:   "create-exec-token",
		Method:        http.MethodPost,
		Path:          "/v1/vms/{id}/exec-tokens",
		Summary:       "Mint a short-lived token that only allows exec in this VM",
		DefaultStatus: http.StatusCreated,
		Tags:          []string{"VMs"},
	}, func(ctx context.Context, in *CreateExecTokenInput) (*ExecTokenOutput, error) {
		ctx, err := in.withCaller(ctx)
		if err != nil {
			return nil, err
		}
		grant, err := svc.MintExecToken(ctx, in.ID, in.Body.TTLSec)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &ExecTokenOutput{CacheControl: noStore, Body: execTokenGrantToBody(grant)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "revoke-exec-token",
		Method:        http.MethodDelete,
		Path:          "/v1/vms/{id}/exec-tokens/{token_id}",
		Summary:       "End one exec token of a VM and the commands running with it",
		DefaultStatus: http.StatusNoContent,
		Tags:          []string{"VMs"},
	}, func(ctx context.Context, in *RevokeExecTokenInput) (*struct{}, error) {
		ctx, err := in.withCaller(ctx)
		if err != nil {
			return nil, err
		}
		if err := svc.RevokeExecToken(ctx, in.ID, in.TokenID); err != nil {
			return nil, mapDomainError(err)
		}
		return nil, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "revoke-exec-tokens",
		Method:        http.MethodDelete,
		Path:          "/v1/vms/{id}/exec-tokens",
		Summary:       "End all exec tokens of a VM and the commands running with them",
		DefaultStatus: http.StatusNoContent,
		Tags:          []string{"VMs"},
	}, func(ctx context.Context, in *ExecTokensInput) (*struct{}, error) {
		ctx, err := in.withCaller(ctx)
		if err != nil {
			return nil, err
		}
		if err := svc.RevokeExecTokens(ctx, in.ID); err != nil {
			return nil, mapDomainError(err)
		}
		return nil, nil
	})
}

// ExecTokenGate decides every request that carries an exec token by that token
// alone, before any other authentication, so that no other right of the caller
// or of a forwarding host can stand in for it. Requests without one go to next.
//
// next is the server's handler with its authentication, and routes the same
// handler without. svc is nil on a host without VMs, where no token is valid,
// and fwd is nil on a host without peers.
func ExecTokenGate(next, routes http.Handler, svc *app.VMService, fwd VMPeerResolver) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, present := execTokenOf(r)
		rest, fromPeer := strings.CutPrefix(r.URL.Path, peerExecTokenPrefix+"/")
		if !present && !fromPeer {
			next.ServeHTTP(w, r)
			return
		}
		if fromPeer {
			w.Header().Set(headerExecTokenChecked, "1")
			r2 := r.Clone(r.Context())
			r2.URL.Path, r2.URL.RawPath = "/"+rest, ""
			r = r2
		}
		if svc == nil || token == "" {
			refuseExecToken(w)
			return
		}
		ctx, vmID, release, err := svc.UseExecToken(r.Context(), token)
		switch {
		case errors.Is(err, app.ErrExecTokenUnknown) && !fromPeer:
			forwardExecToken(w, r, token, svc, fwd)
			return
		case errors.Is(err, domain.ErrExecTokenInvalid):
			refuseExecToken(w)
			return
		case err != nil:
			log.Error("check exec token", "err", err)
			writeForwardError(w, http.StatusServiceUnavailable, "unavailable", "the exec token can't be checked now")
			return
		}
		defer release()
		if !execTokenRoute(r, vmID) {
			writeForwardError(w, http.StatusForbidden, "forbidden", "an exec token only allows exec in its own VM, named by its ID")
			return
		}
		r = r.Clone(ctx)
		r.Header.Del("Authorization")
		r.Header.Del("Cookie")
		// The VM is here. If it has just gone, the request ends here too and
		// is never passed on with this host's own rights.
		r.Header.Set(HeaderForwardedBy, "exec-token")
		if r.Method == http.MethodPost {
			defer limitWritesAfter(ctx, w)()
			withoutDeadlines(routes).ServeHTTP(w, r)
			return
		}
		routes.ServeHTTP(w, r)
	})
}

// limitWritesAfter ends the response soon after ctx, also when the caller
// doesn't read it. Call the returned function when the response is complete,
// so that the next one on the connection is not limited.
func limitWritesAfter(ctx context.Context, w http.ResponseWriter) (done func()) {
	rc := http.NewResponseController(w)
	limited := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(limited)
		_ = rc.SetWriteDeadline(time.Now().Add(execCloseTimeout))
	})
	return func() {
		if !stop() {
			<-limited
			_ = rc.SetWriteDeadline(time.Time{})
		}
	}
}

func refuseExecToken(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	writeForwardError(w, http.StatusUnauthorized, "unauthorized", domain.ErrExecTokenInvalid.Error())
}

// execTokenOf reports whether r carries an exec token anywhere a caller might
// put one, and returns it if it is where it has to be: the only Authorization
// header, with the Bearer scheme.
func execTokenOf(r *http.Request) (token string, present bool) {
	auth := r.Header.Values("Authorization")
	present = slices.ContainsFunc(auth, hasExecToken)
	if !present {
		query, err := url.QueryUnescape(r.URL.RawQuery)
		if err != nil {
			query = r.URL.RawQuery
		}
		return "", hasExecToken(query)
	}
	if len(auth) != 1 {
		return "", true
	}
	scheme, token, _ := strings.Cut(strings.TrimSpace(auth[0]), " ")
	token = strings.TrimSpace(token)
	if !strings.EqualFold(scheme, "Bearer") || !strings.HasPrefix(token, domain.ExecTokenPrefix) {
		return "", true
	}
	return token, true
}

// hasExecToken reports whether a word of s starts like an exec token. The
// prefix may also occur by chance inside another credential.
func hasExecToken(s string) bool {
	return slices.ContainsFunc(strings.FieldsFunc(s, func(c rune) bool { return strings.ContainsRune(" \t,;=&\"'", c) }),
		func(word string) bool { return strings.HasPrefix(word, domain.ExecTokenPrefix) })
}

// execTokenRoute reports whether r is one of the calls an exec token of VM
// vmID allows.
func execTokenRoute(r *http.Request, vmID string) bool {
	if r.URL.RawPath != "" { // an escaped path: not how an ID is written
		return false
	}
	switch r.URL.Path {
	case "/v1/vms/" + vmID + "/exec":
		return r.Method == http.MethodPost
	case "/v1/vms/" + vmID + "/exec/stream":
		return r.Method == http.MethodPost || r.Method == http.MethodGet
	}
	return false
}

// forwardExecToken sends a request whose token this host doesn't know to the
// host of the VM it names. Without one, nobody knows the token.
func forwardExecToken(w http.ResponseWriter, r *http.Request, token string, svc *app.VMService, fwd VMPeerResolver) {
	rest, ok := strings.CutPrefix(r.URL.Path, "/v1/vms/")
	ref, action, _ := strings.Cut(rest, "/")
	if fwd == nil || !ok || ref == "" || r.Header.Get(HeaderForwardedBy) != "" || r.Header.Get(HeaderVia) != "" {
		refuseExecToken(w)
		return
	}
	if _, err := svc.GetVM(r.Context(), ref); !errors.Is(err, domain.ErrNotFound) {
		refuseExecToken(w) // the VM is here, and the token isn't
		return
	}
	baseURL, err := fwd.ResolveVMPeerURL(r.Context(), ref)
	if err != nil {
		writeForwardError(w, http.StatusBadGateway, "vm peer unreachable", "the VM's host can't be found now")
		return
	}
	if baseURL == "" {
		refuseExecToken(w)
		return
	}
	target, err := url.Parse(baseURL)
	if err != nil || target.Host == "" {
		writeForwardError(w, http.StatusBadGateway, "invalid vm peer url", "")
		return
	}
	// As in vmPeerForwardMiddleware: only this host can check the Origin.
	if action == "exec/stream" && r.Method == http.MethodGet && !sameOrigin(r) {
		refuseOrigin(w)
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
			pr.Out.URL.Path, pr.Out.URL.RawPath = peerExecTokenPrefix+pr.In.URL.Path, ""
			pr.Out.Header.Set("Authorization", "Bearer "+token)
			pr.Out.Header.Set(HeaderForwardedBy, self)
			pr.Out.Header.Del("Cookie")
			pr.Out.Header.Del("Origin")
			pr.Out.Header.Del(vmguard.HeaderExecTokenCaller)
		},
		ModifyResponse: func(resp *http.Response) error {
			// An upgrade answers without the mark, but no other host upgrades
			// on this path.
			if resp.StatusCode != http.StatusSwitchingProtocols && resp.Header.Get(headerExecTokenChecked) == "" {
				return errPeerWithoutExecTokens
			}
			resp.Header.Del(headerExecTokenChecked)
			resp.Header.Set(HeaderForwardedTo, baseURL)
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, err error) {
			if errors.Is(err, errPeerWithoutExecTokens) {
				refuseExecToken(rw)
				return
			}
			writeForwardError(rw, http.StatusBadGateway, "vm peer forward failed", err.Error())
		},
	}
	_ = http.NewResponseController(w).EnableFullDuplex() // as in vmPeerForwardMiddleware
	withoutDeadlines(proxy).ServeHTTP(w, r)
}

var errPeerWithoutExecTokens = errors.New("the VM's host does not know exec tokens")
