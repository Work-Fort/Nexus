package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/vmguard"
	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
)

// Peer is another nexus daemon this one may show on its page.
type Peer struct {
	Name string
	URL  string
	// Labels: the peer's labels in peers.list; the peer's own machine.labels win key by key
	// when it answers.
	Labels map[string]string
}

// viaHeader marks a request that a daemon forwarded for a peer. A daemon never forwards a
// request that has it, so a peer's peers are not reachable through a peer and two daemons
// that list each other cannot send a request round in circles.
const viaHeader = "X-Nexus-Via"

// RegisterPeers mounts the page's way to the other daemons:
//
//	GET /v1/peers               the peers with their health, and whether writes pass
//	/v1/peers/NAME/v1/...       the peer's own /v1/ API, forwarded
//
// The browser talks to this daemon only (no CORS, one address). Only /v1/ paths are
// forwarded, never /v1/daemon/ (stopping a daemon is a local act) or /v1/peers, and a
// request that is not a GET or HEAD passes only when allowWrite is set. Peers have no
// authentication of their own: the proxy forwards to the addresses in the configuration,
// never to one taken from a request. own is this daemon's machine name.
func RegisterPeers(mux *http.ServeMux, peers []Peer, allowWrite bool, transport http.RoundTripper, own string) {
	RegisterPeersWithHealthTransport(mux, peers, allowWrite, transport, transport, own, nil, nil)
}

// RegisterPeersWithHealthTransport mounts the peer proxy using forwardTransport for client-forwarded
// requests (/v1/peers/NAME/v1/...) and healthTransport for daemon-to-peer /v1/queue health probes.
// policy, when set, returns the policy whose vm_scope limits apply to forwarded VM requests and
// whose job_scope keeps a caller's job and bundle changes from being forwarded.
// imagePull, when set, classifies possibly private images, which a forwarded VM request may name
// only within the caller's image_scope.
func RegisterPeersWithHealthTransport(mux *http.ServeMux, peers []Peer, allowWrite bool, forwardTransport, healthTransport http.RoundTripper, own string, policy func() *auth.PolicyEngine, imagePull domain.ImagePullAuthorizer) {
	p := &peerProxy{
		byName:          map[string]*httputil.ReverseProxy{},
		order:           peers,
		allowWrite:      allowWrite,
		own:             own,
		transport:       forwardTransport,
		healthTransport: healthTransport,
		policy:          policy,
		imagePull:       imagePull,
	}
	for _, peer := range peers {
		target, err := url.Parse(peer.URL)
		if err != nil {
			continue
		}
		p.byName[peer.Name] = &httputil.ReverseProxy{
			Transport:     forwardTransport,
			FlushInterval: -1, // a followed log is streamed as it arrives
			Rewrite: func(r *httputil.ProxyRequest) {
				r.SetURL(target)
				r.Out.URL.Path = "/" + strings.TrimPrefix(r.In.PathValue("rest"), "/")
				r.Out.URL.RawPath = ""
				r.Out.Header.Set(viaHeader, own)
				r.Out.Header.Del("Origin")
				r.Out.Header.Del("Referer")
				vmPass(r.In.Context()).Rewrite(r.Out)
			},
			ModifyResponse: func(resp *http.Response) error {
				return vmPass(resp.Request.Context()).ModifyResponse(resp)
			},
			ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
				problem(w, http.StatusBadGateway, "the peer does not answer", api.Explain(peer.URL, err).Error())
			},
		}
	}
	mux.HandleFunc("GET /v1/peers", p.list)
	mux.HandleFunc("/v1/peers/{name}/{rest...}", p.forward)
}

type peerProxy struct {
	byName          map[string]*httputil.ReverseProxy
	order           []Peer
	allowWrite      bool
	own             string
	transport       http.RoundTripper
	healthTransport http.RoundTripper
	policy          func() *auth.PolicyEngine
	imagePull       domain.ImagePullAuthorizer

	mu     sync.Mutex
	cached []api.HealthRow
	at     time.Time
}

func problem(w http.ResponseWriter, status int, title, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"title": title, "status": status, "detail": detail})
}

// health reads every peer's queue, at most once in three seconds.
func (p *peerProxy) health(r *http.Request) []api.HealthRow {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cached != nil && time.Since(p.at) < 3*time.Second {
		return p.cached
	}
	ms := make([]api.Machine, len(p.order))
	for i, peer := range p.order {
		ms[i] = api.Machine{Name: peer.Name, URL: peer.URL, Labels: peer.Labels}
	}
	rows := api.HealthWithTransport(r.Context(), ms, "", p.healthTransport)
	for i := range rows {
		rows[i].URL = "" // the page needs the name and the state, not the address
	}
	p.cached, p.at = rows, time.Now()
	return rows
}

func (p *peerProxy) list(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(viaHeader) != "" {
		problem(w, http.StatusNotFound, "not found", "a peer's peers are not reachable through a peer")
		return
	}
	rows := p.health(r)
	if rows == nil {
		rows = []api.HealthRow{}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"self": p.own, "allow_write": p.allowWrite, "peers": rows})
}

func (p *peerProxy) forward(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(viaHeader) != "" {
		problem(w, http.StatusNotFound, "not found", "a peer's peers are not reachable through a peer")
		return
	}
	proxy, ok := p.byName[r.PathValue("name")]
	if !ok {
		problem(w, http.StatusNotFound, "not found", "no peer of that name; GET /v1/peers lists them")
		return
	}
	rest := r.PathValue("rest")
	if !strings.HasPrefix(rest, "v1/") || strings.HasPrefix(rest, "v1/peers") || strings.HasPrefix(rest, "v1/daemon") || strings.HasPrefix(rest, "v1/admin") || strings.HasPrefix(rest, "v1/delegated") || strings.HasPrefix(rest, "v1/artifact-links") || strings.HasPrefix(rest, "v1/storage") || strings.Contains(rest, "..") {
		problem(w, http.StatusForbidden, "not forwarded", "only the peer's /v1/ API is forwarded, and not its daemon, admin, delegated, artifact-link, storage, or peers routes")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && !p.allowWrite {
		problem(w, http.StatusForbidden, "read-only", "this daemon's peer proxy is read-only (set peers.allow_write to change a peer from here)")
		return
	}
	if p.refusesIsolatedRead(r, rest) {
		problem(w, http.StatusForbidden, "forbidden", "a forwarded request cannot carry the original caller, so only node:admin may read an isolated job through a peer")
		return
	}
	if p.refusesJobRead(r, rest) {
		problem(w, http.StatusForbidden, "forbidden", "a peer's jobs are read through this daemon only with node:admin or job:read_all (the peer would take the read as this daemon's own); read your own jobs on the host they are on, or through the job on its head")
		return
	}
	if p.refusesJobWrite(r, rest) {
		problem(w, http.StatusForbidden, "forbidden", "your build:submit permission is limited by a job_scope, so a request that changes jobs or bundles must be sent to the host it is for")
		return
	}
	pass, refusal := p.authorizeVM(r, rest)
	if refusal != nil {
		problem(w, refusal.Status, refusal.Title, refusal.Detail)
		return
	}
	// A forwarded download, image export or followed log can outlast the server's write
	// timeout: lift it for the forwarded answer.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), vmPassKey{}, pass)))
}

// refusesIsolatedRead reports whether r reads an isolated job for a caller without node:admin:
// the peer sees only this daemon's cluster-peer certificate, which never carries the original
// caller, so the read is refused here, before proxying.
func (p *peerProxy) refusesIsolatedRead(r *http.Request, rest string) bool {
	if p.policy == nil {
		return false
	}
	if !strings.HasPrefix(path.Clean("/"+rest), "/v1/jobs/iso-") {
		return false
	}
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		return false
	}
	admin, _ := p.policy().CheckCapability(principal, auth.CapNodeAdmin)
	return !admin
}

// refusesJobWrite reports whether a job_scope keeps r from being forwarded: the peer would take
// the request as this daemon's own and not limit it. Placements and leases make jobs too.
func (p *peerProxy) refusesJobWrite(r *http.Request, rest string) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || p.policy == nil {
		return false
	}
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok || p.policy().JobAccess(principal).All() {
		return false
	}
	to := path.Clean("/"+rest) + "/"
	for _, prefix := range []string{"/v1/jobs/", "/v1/bundles/", "/v1/cluster/place", "/v1/worker/"} {
		if strings.HasPrefix(to, prefix) {
			return true
		}
	}
	return false
}

// refusesJobRead reports whether r reads a peer's jobs for a caller who may not read every job:
// the peer would take the read as this daemon's own and not limit it to the caller's jobs. The
// output reads of a head's placed job that ClusterReads checked against the head's job pass.
func (p *peerProxy) refusesJobRead(r *http.Request, rest string) bool {
	if (r.Method != http.MethodGet && r.Method != http.MethodHead) || p.policy == nil || clusterReadChecked(r.Context()) {
		return false
	}
	to := path.Clean("/"+rest) + "/"
	if !strings.HasPrefix(to, "/v1/jobs/") {
		return false
	}
	caller, ok := domain.CallerFromContext(r.Context())
	if !ok {
		return false
	}
	return !p.policy().GrantsAnyCapability(caller, auth.CapNodeAdmin, auth.CapJobReadAll)
}

type clusterReadKey struct{}

// clusterReadChecked reports whether ClusterReads checked the caller's read of the job.
func clusterReadChecked(ctx context.Context) bool {
	ok, _ := ctx.Value(clusterReadKey{}).(bool)
	return ok
}

type vmPassKey struct{}

func vmPass(ctx context.Context) *vmguard.Pass {
	pass, _ := ctx.Value(vmPassKey{}).(*vmguard.Pass)
	return pass
}

// authorizeVM applies the caller's VM scopes to a request for a peer's VMs: the peer may
// take the request as this daemon's own.
func (p *peerProxy) authorizeVM(r *http.Request, rest string) (*vmguard.Pass, *vmguard.Refusal) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		return nil, nil
	}
	// Without a policy, the identity that runs in a VM is still refused.
	var policy *auth.PolicyEngine
	if p.policy != nil {
		policy = p.policy()
	}
	var peerURL string
	for _, peer := range p.order {
		if peer.Name == r.PathValue("name") {
			peerURL = peer.URL
		}
	}
	return vmguard.Authorize(r,
		vmguard.Caller{Principal: principal, Policy: policy, PathUnchecked: true, ImagePull: p.imagePull},
		vmguard.Peer{URL: peerURL, Transport: p.healthTransport, Self: p.own}, "/"+rest)
}
