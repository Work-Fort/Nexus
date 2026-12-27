// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

// The architecture cases of create-time attaches across two in-process
// nodes: node A holds the device, node B creates the VM run or job attempt
// and attaches through its Manager, which falls back to A's
// POST /v1/peer/remote-devices/{id}/attach over the real peer routes.

// staticCandidates lists A's device as the replicated ownership would.
type staticCandidates struct {
	*httpapi.PeerCrossNodeAttacher
	cands []remotedev.CrossNodeCandidate
}

func (s staticCandidates) Candidates(context.Context, domain.RemoteDeviceSelector) ([]remotedev.CrossNodeCandidate, error) {
	return s.cands, nil
}

// wireCreateTime wires A as a device node and B as a target node for
// create-time attaches of A's device id (serial); it returns the device's
// owner (the caller that connected its tunnel).
func wireCreateTime(t *testing.T, a, b *testNode, id, serial string) string {
	t.Helper()
	d, ok := a.mgr.Get(id)
	if !ok {
		t.Fatal("device not on A")
	}
	a.mgr.SetAttachBinder(a.mgr.LeaseAttachBinder(func(ctx context.Context) *nexusv1.PeerCallerIdentity {
		return httpapi.PublicCallerIdentity(ctx, a.peers)
	}))
	b.mgr.SetCrossNodeAttacher(staticCandidates{
		PeerCrossNodeAttacher: &httpapi.PeerCrossNodeAttacher{Peers: b.peers, Bridges: b.host,
			Caller: func(ctx context.Context) *nexusv1.PeerCallerIdentity {
				return httpapi.PublicCallerIdentity(ctx, b.peers)
			}},
		cands: []remotedev.CrossNodeCandidate{{NodeID: "a", DeviceID: id, Kind: "adb", Serial: serial, Owner: d.Owner}},
	})
	return d.Owner
}

func adbSelector(owner, serial string) []domain.RemoteDeviceSelector {
	return []domain.RemoteDeviceSelector{{Kind: "adb", Owner: owner, Serial: serial}}
}

func deviceLeased(n *testNode, id string) bool {
	for _, d := range n.mgr.List() {
		if d.ID == id && d.Lease != nil {
			return true
		}
	}
	return false
}

// pathRecorder records the paths a node was asked for.
type pathRecorder struct {
	mu    sync.Mutex
	paths []string
}

func (p *pathRecorder) add(s string) {
	p.mu.Lock()
	p.paths = append(p.paths, s)
	p.mu.Unlock()
}

func (p *pathRecorder) any(match func(string) bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.paths {
		if match(s) {
			return true
		}
	}
	return false
}

// An older device node without /attach (404, or 405 from a mux that knows
// the path for another method) fails a create-time attach closed for both
// a prepared VM run and a job attempt: B never falls back to interactive
// /lease, A's device stays free, no bridge is left on B, and B's prepared
// run and attempt namespace are released.
func TestCreateTimeAttachOldPeerFailsClosed(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusMethodNotAllowed} {
		for _, target := range []string{"vm", "job"} {
			t.Run(http.StatusText(status)+"/"+target, func(t *testing.T) {
				nodes := newTestCluster(t, "a", "b")
				a, b := nodes["a"], nodes["b"]
				_, id := connectDevice(t, a, "SEROLD")
				owner := wireCreateTime(t, a, b, id, "SEROLD")
				rec := &pathRecorder{}
				a.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
					rec.add(r.Method + " " + r.URL.Path)
					if strings.HasSuffix(r.URL.Path, "/attach") {
						http.Error(w, http.StatusText(status), status)
						return true
					}
					return false
				})
				ctx := auth.WithPrincipal(context.Background(), auth.Principal{Subject: "agent-w", AuthMethod: "oidc"})

				var err error
				switch target {
				case "vm":
					cancel, perr := b.host.PrepareVM(remotedev.BridgeVM{ID: "vm-n", InstanceID: "inst-n", IP: "127.0.0.1", Gateway: "127.0.0.1", Owner: "agent-w"}, time.Minute)
					if perr != nil {
						t.Fatal(perr)
					}
					_, err = b.mgr.Attach(ctx, domain.RemoteDeviceAttachRequest{VMID: "vm-n", VMInstanceID: "inst-n", Principal: "agent-w",
						BindIP: "127.0.0.1", ClientIP: "127.0.0.1", Selectors: adbSelector(owner, "SEROLD")})
					cancel("vm create failed")
				case "job":
					nw := &attemptNet{released: map[string]int{}}
					prep := &remotedev.LazyAttemptPreparer{}
					prep.Set(&remotedev.JobAttemptPreparer{Host: b.host, Network: nw})
					_, end, perr := prep.PrepareJobAttempt(ctx, "job-n", "att-n", "agent-w")
					if perr != nil {
						t.Fatal(perr)
					}
					_, err = b.mgr.Attach(ctx, domain.RemoteDeviceAttachRequest{JobID: "job-n", AttemptID: "att-n", Principal: "agent-w",
						Selectors: adbSelector(owner, "SEROLD")})
					if ns := prep.AttemptNetNS("job-n", "att-n"); ns != "" {
						t.Fatalf("attempt namespace in use after a refused attach: %q", ns)
					}
					if b.host.HasJobBridges("job-n", "att-n") {
						t.Fatal("bridge left on B")
					}
					end("remote device attach failed")
					if nw.released["att-n"] != 1 {
						t.Fatalf("attempt namespace released %d times", nw.released["att-n"])
					}
				}
				if err == nil || !errors.Is(err, domain.ErrUnavailable) {
					t.Fatalf("attach through an old peer: %v", err)
				}
				if !rec.any(func(s string) bool { return strings.HasSuffix(s, "/attach") }) {
					t.Fatal("A was never asked for /attach")
				}
				if rec.any(func(s string) bool { return strings.HasSuffix(s, "/lease") || strings.HasSuffix(s, "/bridges") }) {
					t.Fatalf("fell back past /attach: %v", rec.paths)
				}
				if deviceLeased(a, id) {
					t.Fatal("A's device leased after an old-peer refusal")
				}
				if b.host.Active() != 0 {
					t.Fatalf("bridges on B: %d", b.host.Active())
				}
			})
		}
	}
}

const archPolicy = `{"nexus": [
	{"principals": ["oidc:carol"], "capabilities": ["vm:launch", "device:use"]},
	{"principals": ["oidc:flow"], "capabilities": ["vm:launch", "device:use", "device:delegate"]},
	{"principals": ["oidc:personal"], "capabilities": ["vm:launch", "device:use"]}
]}`

// Over the peer path (B's create-time attach to A's /attach): a caller with
// only personal device:use naming a different, Hive-granted worker is
// refused before A asks the authorizer or leases anything; a caller who
// owns the phone naming a worker Hive denies is refused before leasing
// (no owner-lend bypass); a delegating caller goes through. The local path
// (VMService.CreateVM, scheduler Submit) is covered by
// TestCreateVMPrincipalNeedsDeviceUse and TestSubmitPrincipalNeedsDeviceUse.
func TestCreateTimeAttachDelegationRefusedOnPeerPath(t *testing.T) {
	pe, err := auth.ParsePolicy([]byte(archPolicy))
	if err != nil {
		t.Fatal(err)
	}
	az := &denyAuthz{deny: map[string]bool{"oidc:carol": true, "denied-worker": true}}
	nodes := newTestClusterWith(t, clusterOpts{authz: az, policy: pe}, "a", "b")
	a, b := nodes["a"], nodes["b"]
	_, id := connectDevice(t, a, "SERDEL")
	owner := wireCreateTime(t, a, b, id, "SERDEL")
	if owner != "oidc:carol" {
		t.Fatalf("device owner %q, want the connecting caller oidc:carol", owner)
	}
	nw := &attemptNet{released: map[string]int{}}
	prep := &remotedev.LazyAttemptPreparer{}
	prep.Set(&remotedev.JobAttemptPreparer{Host: b.host, Network: nw})

	attach := func(caller, worker, att string) error {
		ctx := auth.WithPrincipal(context.Background(), auth.Principal{Subject: caller, AuthMethod: "oidc"})
		_, end, err := prep.PrepareJobAttempt(ctx, "job-"+att, att, worker)
		if err != nil {
			t.Fatal(err)
		}
		_, aerr := b.mgr.Attach(ctx, domain.RemoteDeviceAttachRequest{JobID: "job-" + att, AttemptID: att, Principal: worker, Selectors: adbSelector(owner, "SERDEL")})
		if aerr != nil {
			end("remote device attach failed")
		}
		return aerr
	}
	denied := func(err error) bool {
		var d *domain.RemoteDeviceDeniedError
		return errors.As(err, &d) || errors.Is(err, domain.ErrForbidden)
	}

	if err := attach("oidc:personal", "agent-w", "att-1"); !denied(err) {
		t.Fatalf("personal device:use acting for another worker: %v", err)
	}
	if az.count() != 0 {
		t.Fatal("authorizer asked before the delegation check")
	}
	if deviceLeased(a, id) || b.host.Active() != 0 {
		t.Fatal("leased or bridged despite the delegation refusal")
	}

	if err := attach(owner, owner, "att-2"); !denied(err) {
		t.Fatalf("owner caller, denied worker: %v", err)
	}
	if az.count() == 0 {
		t.Fatal("worker never checked with the authorizer")
	}
	if deviceLeased(a, id) || b.host.Active() != 0 {
		t.Fatal("leased or bridged for a denied worker")
	}

	if err := attach("oidc:flow", "agent-w", "att-3"); err != nil {
		t.Fatalf("delegating caller: %v", err)
	}
	if !deviceLeased(a, id) || !b.host.HasJobBridges("job-att-3", "att-3") {
		t.Fatal("delegated attach left no lease or bridge")
	}
}

// Interactive hot-lend (POST /v1/remote-devices/{id}/lease) reaches only a
// running VM: a prepared, not yet started VM run and a job attempt (prepared
// or active) are refused with 404 and no lease or bridge is made. A running
// VM still leases, so the refusals are about the target.
func TestInteractiveHotLendRefusesPreparedTargets(t *testing.T) {
	nodes := newTestCluster(t, "a", "b")
	a, b := nodes["a"], nodes["b"]
	_, id := connectDevice(t, a, "SERHOT")

	cancelVM, err := b.host.PrepareVM(remotedev.BridgeVM{ID: "vm-p", InstanceID: "inst-p", IP: "127.0.0.1", Gateway: "127.0.0.1", Owner: "carol"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer cancelVM("test done")
	cancelJob, err := b.host.PrepareJob(remotedev.BridgeJob{JobID: "job-p", AttemptID: "att-p", IP: "127.0.0.1", Gateway: "127.0.0.1", NetNSPath: "/run/netns/att-p", Owner: "carol"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer cancelJob("test done")

	refuse := func(stage string) {
		t.Helper()
		for _, vm := range []string{"vm-p", "job-p", remotedev.JobBridgeKey("job-p")} {
			for _, via := range []*testNode{a, b} {
				code, body := doJSON(t, http.MethodPost, via.srv.URL+"/v1/remote-devices/"+id+"/lease", map[string]any{"vm_id": vm, "ttl_sec": 60})
				if code != http.StatusNotFound {
					t.Fatalf("%s: hot-lend to %q via %s = %d %v, want 404", stage, vm, via.id, code, body)
				}
			}
		}
		if deviceLeased(a, id) || b.host.Active() != 0 || b.host.HasJobBridges("job-p", "att-p") {
			t.Fatalf("%s: lease or bridge made by a refused hot-lend", stage)
		}
	}
	refuse("prepared")
	if !b.host.ActivateJob("job-p", "att-p") {
		t.Fatal("activate job attempt")
	}
	refuse("job attempt active")

	b.vms.mu.Lock()
	b.vms.vms["vm-live"] = remotedev.BridgeVM{ID: "vm-live", InstanceID: "inst-l", IP: "127.0.0.1", Gateway: "127.0.0.1", Owner: "carol"}
	b.vms.mu.Unlock()
	if code, body := doJSON(t, http.MethodPost, b.srv.URL+"/v1/remote-devices/"+id+"/lease", map[string]any{"vm_id": "vm-live", "ttl_sec": 60}); code != http.StatusOK {
		t.Fatalf("hot-lend to a running VM = %d %v", code, body)
	}
}
