package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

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
	RegisterPeersWithHealthTransport(mux, peers, allowWrite, transport, transport, own)
}

// RegisterPeersWithHealthTransport mounts the peer proxy using forwardTransport for client-forwarded
// requests (/v1/peers/NAME/v1/...) and healthTransport for daemon-to-peer /v1/queue health probes.
func RegisterPeersWithHealthTransport(mux *http.ServeMux, peers []Peer, allowWrite bool, forwardTransport, healthTransport http.RoundTripper, own string) {
	p := &peerProxy{
		byName:          map[string]*httputil.ReverseProxy{},
		order:           peers,
		allowWrite:      allowWrite,
		own:             own,
		transport:       forwardTransport,
		healthTransport: healthTransport,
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
	if !strings.HasPrefix(rest, "v1/") || strings.HasPrefix(rest, "v1/peers") || strings.HasPrefix(rest, "v1/daemon") || strings.HasPrefix(rest, "v1/admin") || strings.Contains(rest, "..") {
		problem(w, http.StatusForbidden, "not forwarded", "only the peer's /v1/ API is forwarded, and not its daemon, admin, or peers routes")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && !p.allowWrite {
		problem(w, http.StatusForbidden, "read-only", "this daemon's peer proxy is read-only (set peers.allow_write to change a peer from here)")
		return
	}
	proxy.ServeHTTP(w, r)
}
