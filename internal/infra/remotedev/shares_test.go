// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	flowv1 "github.com/Work-Fort/Proto/gen/go/workfort/flow/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// flowStub is Flow's side of POST /v1/resource-share-events.
type flowStub struct {
	*httptest.Server
	mu     sync.Mutex
	raw    []string
	events []*flowv1.CreateResourceShareEventRequest
	// answer, when set, is called before the event is recorded.
	answer func(n int, w http.ResponseWriter, ev *flowv1.CreateResourceShareEventRequest)
	calls  int
}

func newFlowStub(t *testing.T) *flowStub {
	f := &flowStub{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		ev := &flowv1.CreateResourceShareEventRequest{}
		if r.Method != http.MethodPost || r.URL.Path != "/v1/resource-share-events" || wire.Unmarshal(raw, ev) != nil {
			t.Errorf("%s %s %s", r.Method, r.URL.Path, raw)
		}
		f.mu.Lock()
		f.calls++
		n, answer := f.calls, f.answer
		f.raw, f.events = append(f.raw, string(raw)), append(f.events, ev)
		f.mu.Unlock()
		if answer != nil {
			answer(n, w, ev)
			return
		}
		_, _ = w.Write([]byte(`{"status":"delivered","wake_id":"wake_1"}`))
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *flowStub) notifier(t *testing.T) *FlowShares {
	t.Helper()
	n, err := NewFlowShares(FlowSharesConfig{URL: f.URL + "/"})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// got lists the events as "action recipient scope", sorted.
func (f *flowStub) got() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, e := range f.events {
		out = append(out, e.GetAction()+" "+e.GetRecipientAgentId()+" "+e.GetScope())
	}
	slices.Sort(out)
	return out
}

func (f *flowStub) want(t *testing.T, want ...string) {
	t.Helper()
	slices.Sort(want)
	eventually(t, func() bool { return len(f.got()) >= len(want) }, fmt.Sprintf("events %q", want))
	if got := f.got(); !slices.Equal(got, want) {
		t.Fatalf("events = %q, want %q", got, want)
	}
}

// pair returns the one shared and the one revoked event, which must fit.
func (f *flowStub) pair(t *testing.T) (shared, revoked *flowv1.CreateResourceShareEventRequest) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.events) != 2 {
		t.Fatalf("%d events", len(f.events))
	}
	shared, revoked = f.events[0], f.events[1]
	if shared.GetAction() != "shared" || shared.GetOnlineOnly() || revoked.GetAction() != "revoked" || !revoked.GetOnlineOnly() ||
		shared.GetVersion() == "" || shared.GetVersion() != revoked.GetVersion() || shared.GetResourceId() != revoked.GetResourceId() ||
		shared.GetRecipientAgentId() != revoked.GetRecipientAgentId() {
		t.Fatalf("events %v and %v", shared, revoked)
	}
	return shared, revoked
}

// shareTiming makes the waits short. Call it before newEnv.
func shareTiming(t *testing.T, grace time.Duration) {
	g, b, r := shareGrace, shareBridgeDelay, shareRetryBackoff
	shareGrace, shareBridgeDelay, shareRetryBackoff = grace, 20*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { shareGrace, shareBridgeDelay, shareRetryBackoff = g, b, r })
}

func (e *testEnv) share(t *testing.T, id string, agents []string, teams ...string) {
	t.Helper()
	if _, _, err := e.m.PutSessionGrants(id, 0, grantees(agents, teams...), true, nil); err != nil {
		t.Fatal(err)
	}
}

// vmNet resolves vm-1, which runs as agent, in run inst.
func vmNet(agent, inst string) VMResolver {
	return func(context.Context, string) (VMNetwork, error) {
		return VMNetwork{ID: "vm-1", IP: "127.0.0.1", Gateway: "127.0.0.1", Owner: "flow", RunsAs: agent, InstanceID: inst}, nil
	}
}

func (e *testEnv) lend(t *testing.T, id string, ttl time.Duration) domain.RemoteDeviceLease {
	t.Helper()
	l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: id, VMRef: "vm-1", OwnerLend: "alice", TTL: ttl, UntilRevoked: ttl == 0})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// lendHive allows every owner-lend and answers session checks by the list. There
// are no standing grants but those of anybody.
type lendHive struct {
	sessionHive
	anybody bool
}

func (h *lendHive) CheckDeviceUse(ctx context.Context, r domain.RemoteDeviceAuthzRequest) (bool, string, error) {
	if r.OwnerLend {
		return true, ReasonOwnerLend, nil
	}
	if r.SessionGrants == nil {
		return h.anybody, "granted_agent", nil
	}
	return h.sessionHive.CheckDeviceUse(ctx, r)
}

// shareEnv is a node with an authorizer, a Flow and VMs.
func shareEnv(t *testing.T) (*testEnv, *flowStub, *vmFleet) {
	shareTiming(t, 50*time.Millisecond)
	flow := newFlowStub(t)
	e := newEnv(t, func(o *Options) { o.Authz, o.Shares = &lendHive{}, flow.notifier(t) })
	return e, flow, newFleet(t, e.m)
}

// quiet fails if an event follows those so far, once every notice is settled.
func (f *flowStub) quiet(t *testing.T, e *testEnv) {
	t.Helper()
	before := len(f.got())
	time.Sleep(3 * shareGrace)
	if got := f.got(); len(got) != before {
		t.Fatalf("more events: %q", got)
	}
}

func TestLendToAgentJourney(t *testing.T) {
	t.Run("lent to a running agent", func(t *testing.T) {
		e, flow, f := shareEnv(t)
		inst := f.start("vm-1", "agt_1", "flow")
		// Flow is told only once the VM can use the device.
		ready := make(chan int, 4)
		flow.answer = func(_ int, w http.ResponseWriter, _ *flowv1.CreateResourceShareEventRequest) {
			ready <- f.endpoints("vm-1")
		}
		e.m.SetVMResolver(vmNet("agt_1", inst))
		id := e.dial("alice").register(adb("PHONE"))[0].ID
		f.wantDetachedNow("vm-1")
		l := e.lend(t, id, time.Hour)
		flow.want(t, "shared agt_1 lease")
		if n := <-ready; n != 1 {
			t.Fatalf("told with %d endpoints", n)
		}
		// A renewal tells nobody.
		if _, err := e.m.ExtendIf(context.Background(), ExtendRequest{DeviceID: id, TTL: 2 * time.Hour}, nil); err != nil {
			t.Fatal(err)
		}
		flow.quiet(t, e)
		if err := e.m.Unlease(context.Background(), id); err != nil {
			t.Fatal(err)
		}
		flow.want(t, "shared agt_1 lease", "revoked agt_1 lease")
		shared, revoked := flow.pair(t)
		if !shared.GetExpiresAt().AsTime().Equal(*l.ExpiresAt) || revoked.GetExpiresAt() != nil || shared.GetResourceId() != id ||
			shared.GetResourceKind() != "adb" || shared.GetSharer() != "alice" {
			t.Fatalf("events %v and %v", shared, revoked)
		}
	})

	t.Run("lent to a dormant agent", func(t *testing.T) {
		e, flow, f := shareEnv(t)
		e.m.SetVMResolver(vmNet("agt_1", ""))
		id := e.dial("alice").register(adb("PHONE"))[0].ID
		e.lend(t, id, 0)
		flow.want(t, "shared agt_1 lease")
		f.start("vm-1", "agt_1", "flow") // woken: the same turn
		f.wantAttached("vm-1")
		flow.quiet(t, e)
		// A lease that ends with the VM run is over for the agent too.
		f.stop("vm-1")
		flow.want(t, "shared agt_1 lease", "revoked agt_1 lease")
		flow.pair(t)
		// A new lease is a new share.
		e.lend(t, id, 0)
		eventually(t, func() bool { return len(flow.got()) == 3 }, "the next share")
		flow.mu.Lock()
		defer flow.mu.Unlock()
		if flow.events[2].GetVersion() == flow.events[0].GetVersion() {
			t.Fatal("version used again")
		}
	})

	t.Run("nobody lent it", func(t *testing.T) {
		e, flow, _ := shareEnv(t)
		e.m.opts.Authz.(*lendHive).anybody = true
		c := e.dial("alice")
		id := c.register(adb("PHONE"))[0].ID
		ctx := context.Background()
		for name, req := range map[string]LeaseRequest{
			"the owner itself":     {DeviceID: id, OwnerLend: "alice"},
			"somebody with access": {DeviceID: id, JobID: "job", Principal: "agt_1", Lessee: "agt_1"},
		} {
			if _, err := e.m.Lease(ctx, req); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if err := e.m.Unlease(ctx, id); err != nil {
				t.Fatal(err)
			}
		}
		e.m.SetVMResolver(vmNet("oidc:bob", "")) // a person, no agent
		e.lend(t, id, 0)
		c.register()
		flow.quiet(t, e)
		flow.want(t)
	})

	t.Run("listed running agent", func(t *testing.T) {
		e, flow, f := shareEnv(t)
		ready := make(chan int, 4)
		flow.answer = func(_ int, w http.ResponseWriter, _ *flowv1.CreateResourceShareEventRequest) {
			ready <- f.endpoints("vm-1")
		}
		f.start("vm-1", "agt_1", "flow")
		c := e.dial("alice")
		id := c.register(tab("TAB"))[0].ID
		e.share(t, id, []string{"agt_1"}, "team-1")
		flow.want(t, "shared agt_1 session")
		if n := <-ready; n != 1 {
			t.Fatalf("told with %d endpoints", n)
		}
		// Edits that keep it, and using the device, tell nobody.
		e.share(t, id, []string{"agt_1"})
		_ = f.connect("vm-1").Close()
		flow.quiet(t, e)
		e.put(t, id, grantees(nil))
		flow.want(t, "shared agt_1 session", "revoked agt_1 session")
		if shared, _ := flow.pair(t); shared.GetExpiresAt() != nil {
			t.Fatalf("deadline: %v", shared)
		}
		f.wantDetached("vm-1")
	})

	t.Run("listed dormant agent", func(t *testing.T) {
		e, flow, f := shareEnv(t)
		c := e.dial("alice")
		id := c.register(tab("TAB"))[0].ID
		e.share(t, id, []string{"agt_1"})
		flow.want(t, "shared agt_1 session")
		f.start("vm-1", "agt_1", "flow")
		f.wantAttached("vm-1")
		f.stop("vm-1")
		f.start("vm-1", "agt_1", "flow")
		f.wantAttached("vm-1")
		flow.quiet(t, e)
		c.register() // the share ends
		flow.want(t, "shared agt_1 session", "revoked agt_1 session")
		flow.pair(t)
		f.wantDetached("vm-1")
		c.register(tab("TAB")) // back, but shared with nobody
		flow.quiet(t, e)
	})

	t.Run("already attached by a team", func(t *testing.T) {
		shareTiming(t, 50*time.Millisecond)
		flow := newFlowStub(t)
		hive := &lendHive{sessionHive: sessionHive{teams: map[string][]string{"team-1": {"agt_1"}}}}
		e := newEnv(t, func(o *Options) { o.Authz, o.Shares = hive, flow.notifier(t) })
		f := newFleet(t, e.m)
		f.start("vm-1", "agt_1", "flow")
		id := e.dial("alice").register(tab("TAB"))[0].ID
		e.share(t, id, nil, "team-1")
		f.wantAttached("vm-1")
		flow.quiet(t, e)
		flow.want(t) // teams are never told
		e.share(t, id, []string{"agt_1"}, "team-1")
		flow.want(t, "shared agt_1 session")
	})

	t.Run("lent as well as listed", func(t *testing.T) {
		e, flow, f := shareEnv(t)
		inst := f.start("vm-1", "agt_1", "flow")
		e.m.SetVMResolver(vmNet("agt_1", inst))
		c := e.dial("alice")
		id := c.register(tab("TAB"))[0].ID
		e.share(t, id, []string{"agt_1"})
		flow.want(t, "shared agt_1 session")
		e.lend(t, id, 0)
		if err := e.m.Unlease(context.Background(), id); err != nil {
			t.Fatal(err)
		}
		flow.quiet(t, e) // one turn, and it may still use the device
		c.register()
		flow.want(t, "shared agt_1 session", "revoked agt_1 session")
	})

	t.Run("quiet lists", func(t *testing.T) {
		e, flow, _ := shareEnv(t)
		c := e.dial("alice")
		id := c.register(tab("TAB"))[0].ID
		e.put(t, id, grantees([]string{"agt_1"}))              // notify_direct is off
		e.share(t, id, []string{"agt_1"}, "team-1")            // it was listed already
		e.share(t, id, []string{"agt_1", "oidc:bob", "alice"}) // no agents
		many := []string{"agt_1", "oidc:bob", "alice"}
		for i := range maxDirectShares + 1 {
			many = append(many, fmt.Sprintf("agt_bulk%d", i))
		}
		e.share(t, id, many)
		e.wantGrants(t, id, len(many), 0)
		e.put(t, id, grantees(nil))
		flow.quiet(t, e)
		flow.want(t)
		// At the limit each one is told.
		var want []string
		for _, a := range many[3 : 3+maxDirectShares] {
			want = append(want, "shared "+a+" session")
		}
		e.share(t, id, append(slices.Clone(many[3:3+maxDirectShares]), many[3]))
		flow.want(t, want...)
	})

	t.Run("ephemeral worker", func(t *testing.T) {
		// Flow knows the workers; its answer settles the notice and changes
		// nothing about the device.
		e, flow, f := shareEnv(t)
		flow.answer = func(_ int, w http.ResponseWriter, _ *flowv1.CreateResourceShareEventRequest) {
			_, _ = w.Write([]byte(`{"status":"suppressed"}`))
		}
		f.start("vm-1", "worker-1", "flow")
		id := e.dial("alice").register(tab("TAB"))[0].ID
		e.share(t, id, []string{"worker-1"})
		flow.want(t, "shared worker-1 session")
		f.wantAttached("vm-1")
		flow.quiet(t, e)
	})

	// A standing grant attaches devices by itself. That is no direct share,
	// however the attachment comes about, so it tells nobody.
	t.Run("standing grant attaches and reconnects", func(t *testing.T) {
		shareTiming(t, 50*time.Millisecond)
		flow, hive := newFlowStub(t), newStubHive("agt_1")
		e := newEnv(t, func(o *Options) { o.Authz, o.Shares = hive, flow.notifier(t) })
		e.m.EnableAuthorityFeed()
		e.m.AuthorityUp()
		f := newFleet(t, e.m)
		quiet := func(step string) {
			t.Helper()
			flow.quiet(t, e)
			if got := flow.got(); len(got) != 0 {
				t.Fatalf("%s: events %q", step, got)
			}
		}
		c := e.dial("alice")
		c.register(adb("PHONE"))
		quiet("connected while the agent is dormant")
		f.start("vm-1", "agt_1", "flow")
		f.wantAttached("vm-1")
		quiet("attached when the VM started")
		c.register() // unplugged
		f.wantDetached("vm-1")
		c.register(adb("PHONE"))
		f.wantAttached("vm-1")
		quiet("plugged in again")
		_ = c.ws.Close()
		f.wantDetached("vm-1")
		c = e.dial("alice")
		id := c.register(adb("PHONE"))[0].ID
		f.wantAttached("vm-1")
		quiet("client reconnected")
		f.stop("vm-1")
		inst := f.start("vm-1", "agt_1", "flow")
		f.wantAttached("vm-1")
		quiet("VM restarted")
		hive.set(e.m, "agt_1", false)
		f.wantDetached("vm-1")
		hive.set(e.m, "agt_1", true)
		f.wantAttached("vm-1")
		quiet("grant removed and added again")

		// A deliberate lend of the same device is told. When the device comes
		// back after that, only the standing grant does.
		e.m.SetVMResolver(vmNet("agt_1", inst))
		e.lend(t, id, 0)
		flow.want(t, "shared agt_1 lease")
		c.register()
		flow.want(t, "shared agt_1 lease", "revoked agt_1 lease")
		f.wantDetached("vm-1")
		c.register(adb("PHONE"))
		f.wantAttached("vm-1")
		flow.quiet(t, e)
		flow.pair(t)
	})
}

// wantDetachedNow fails if the VM has an endpoint.
func (f *vmFleet) wantDetachedNow(id string) {
	f.t.Helper()
	if n := f.endpoints(id); n != 0 {
		f.t.Fatalf("%d endpoints", n)
	}
}

// An agent that runs but can't get the device yet is told when its VM ends.
func TestShareWaitsForRunningAgent(t *testing.T) {
	shareTiming(t, 20*time.Millisecond)
	flow := newFlowStub(t)
	hive := &fakeAuthz{allow: func(domain.RemoteDeviceAuthzRequest) (bool, string) { return false, "not_granted" }}
	e := newEnv(t, func(o *Options) { o.Authz, o.Shares = hive, flow.notifier(t) })
	f := newFleet(t, e.m)
	f.start("vm-1", "agt_1", "flow")
	id := e.dial("alice").register(tab("TAB"))[0].ID
	e.share(t, id, []string{"agt_1"})
	f.settle()
	flow.quiet(t, e)
	flow.want(t)
	f.stop("vm-1")
	flow.want(t, "shared agt_1 session")
	// Ended before it was told: nothing to take back.
	f.start("vm-2", "agt_2", "flow")
	e.share(t, id, []string{"agt_1", "agt_2"})
	f.settle()
	e.put(t, id, grantees([]string{"agt_1"}))
	flow.quiet(t, e)
	flow.want(t, "shared agt_1 session")
}

func TestShareNoticesFailOpen(t *testing.T) {
	use := func(t *testing.T, e *testEnv) {
		t.Helper()
		f := newFleet(t, e.m)
		f.start("vm-1", "agt_1", "flow")
		e.m.SetVMResolver(vmNet("agt_1", f.w.LiveInstance("vm-1")))
		start := time.Now()
		c := e.dial("alice")
		ids := c.register(adb("PHONE"), tab("TAB"))
		for _, d := range ids {
			if d.Serial == "PHONE" {
				e.lend(t, d.ID, 0)
				if err := e.m.Unlease(context.Background(), d.ID); err != nil {
					t.Fatal(err)
				}
				continue
			}
			e.share(t, d.ID, []string{"agt_1"})
			f.wantAttached("vm-1")
			e.put(t, d.ID, grantees(nil))
			f.wantDetached("vm-1")
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("took %v", d)
		}
	}
	t.Run("no flow", func(t *testing.T) {
		n, err := NewFlowShares(FlowSharesConfig{})
		if n != nil || err != nil {
			t.Fatalf("unset URL: %v, %v", n, err)
		}
		e := newEnv(t, func(o *Options) { o.Authz = &lendHive{} })
		use(t, e)
		if n := len(e.m.shares.active); n != 0 {
			t.Fatalf("%d shares tracked", n)
		}
	})
	t.Run("flow hangs", func(t *testing.T) {
		shareTiming(t, 20*time.Millisecond)
		flow := newFlowStub(t)
		release := make(chan struct{})
		flow.answer = func(int, http.ResponseWriter, *flowv1.CreateResourceShareEventRequest) { <-release }
		e := newEnv(t, func(o *Options) { o.Authz, o.Shares = &lendHive{}, flow.notifier(t) })
		t.Cleanup(func() { close(release) }) // before the env closes
		use(t, e)
	})
	t.Run("flow is down for a moment", func(t *testing.T) {
		shareTiming(t, 20*time.Millisecond)
		flow := newFlowStub(t)
		flow.answer = func(n int, w http.ResponseWriter, _ *flowv1.CreateResourceShareEventRequest) {
			if n == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		}
		e := newEnv(t, func(o *Options) { o.Authz, o.Shares = &lendHive{}, flow.notifier(t) })
		id := e.dial("alice").register(tab("TAB"))[0].ID
		e.share(t, id, []string{"agt_1"})
		flow.want(t, "shared agt_1 session", "shared agt_1 session")
		flow.mu.Lock()
		defer flow.mu.Unlock()
		if flow.raw[0] != flow.raw[1] {
			t.Fatalf("retry %s after %s", flow.raw[1], flow.raw[0])
		}
	})
	t.Run("flow refuses", func(t *testing.T) {
		shareTiming(t, 20*time.Millisecond)
		flow := newFlowStub(t)
		flow.answer = func(_ int, w http.ResponseWriter, _ *flowv1.CreateResourceShareEventRequest) {
			w.WriteHeader(http.StatusForbidden)
		}
		e := newEnv(t, func(o *Options) { o.Authz, o.Shares = &lendHive{}, flow.notifier(t) })
		id := e.dial("alice").register(tab("TAB"))[0].ID
		e.share(t, id, []string{"agt_1"})
		flow.want(t, "shared agt_1 session")
		flow.quiet(t, e)
		e.wantGrants(t, id, 1, 0)
	})
}

// Nothing about the device but its kind and opaque ID leaves Nexus.
func TestShareEventHoldsNoDetails(t *testing.T) {
	e, flow, f := shareEnv(t)
	inst := f.start("vm-1", "agt_1", "flow")
	e.m.SetVMResolver(vmNet("agt_1", inst))
	c := e.dial("alice")
	const title, url = "Quarterly results - Bank", "https://bank.example/accounts"
	secret := []string{"SERIAL-1", "SERIAL-2", title, url, "local-1", "127.0.0.1", "vm-1", inst, "rdl_"}
	ids := c.register(RegisteredDevice{Kind: "browser", Serial: "SERIAL-1", Label: title, LocalID: "local-1", SessionOnly: true},
		RegisteredDevice{Kind: "serial", Serial: "SERIAL-2", Label: url})
	for _, d := range ids {
		if d.Serial == "SERIAL-2" {
			secret = append(secret, e.lend(t, d.ID, time.Hour).Endpoint)
			continue
		}
		e.share(t, d.ID, []string{"agt_1"})
	}
	flow.want(t, "shared agt_1 lease", "shared agt_1 session")
	c.register()
	flow.want(t, "shared agt_1 lease", "shared agt_1 session", "revoked agt_1 lease", "revoked agt_1 session")
	allowed := []string{"action", "resource_kind", "resource_id", "recipient_agent_id", "sharer", "scope", "version", "expires_at", "online_only"}
	for _, raw := range flow.raw {
		for _, s := range secret {
			if strings.Contains(raw, s) {
				t.Errorf("%q in %s", s, raw)
			}
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			t.Fatal(err)
		}
		for k := range m {
			if !slices.Contains(allowed, k) {
				t.Errorf("field %q in %s", k, raw)
			}
		}
		if id, _ := m["resource_id"].(string); !strings.HasPrefix(id, "rdev_") {
			t.Errorf("resource_id in %s", raw)
		}
	}
}

func TestNewFlowShares(t *testing.T) {
	for _, cfg := range []FlowSharesConfig{{URL: "ftp://x"}, {URL: "https://flow.example", CertFile: "c.pem"}} {
		if _, err := NewFlowShares(cfg); err == nil {
			t.Errorf("%+v accepted", cfg)
		}
	}
	dir := t.TempDir()
	var auths []string
	var target string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auths = append(auths, r.Header.Get("Authorization"))
		if target != "" {
			http.Redirect(w, r, target, http.StatusTemporaryRedirect)
		}
	}))
	defer srv.Close()
	tok := filepath.Join(dir, "token")
	f, err := NewFlowShares(FlowSharesConfig{URL: srv.URL, TokenFile: tok})
	if err != nil {
		t.Fatal(err)
	}
	ev := domain.RemoteDeviceShareEvent{Action: domain.RemoteDeviceShared, DeviceID: "rdev_1", Recipient: "agt_1"}
	if err := f.NotifyRemoteDeviceShare(context.Background(), ev); err == nil || len(auths) != 0 {
		t.Fatalf("no token file: %v after %d calls", err, len(auths))
	}
	for _, v := range []string{"one", "two"} { // a rotated token is used at once
		if err := os.WriteFile(tok, []byte(v+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := f.NotifyRemoteDeviceShare(context.Background(), ev); err != nil {
			t.Fatal(err)
		}
	}
	target = srv.URL + "/elsewhere"
	if err := f.NotifyRemoteDeviceShare(context.Background(), ev); err == nil || errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("redirect: %v", err)
	}
	if want := []string{"Bearer one", "Bearer two", "Bearer two"}; !slices.Equal(auths, want) {
		t.Fatalf("authorization = %q", auths)
	}
}
