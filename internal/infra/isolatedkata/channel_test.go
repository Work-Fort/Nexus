// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/isolatedverify"
)

type fakeChannel struct {
	calls   *[]string
	revoked bool
	conns   int
	cid     uint32
	alive   func() bool
}

func (c *fakeChannel) BindLiveTarget(cid uint32, alive func() bool) error {
	c.cid, c.alive = cid, alive
	return nil
}
func (c *fakeChannel) Revoke(ctx context.Context, _ string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	*c.calls = append(*c.calls, "revoke")
	c.revoked = true
	return nil
}
func (c *fakeChannel) Revoked() bool    { return c.revoked }
func (c *fakeChannel) ActiveConns() int { return c.conns }

// orderRuntime records task kills and deletes in the channel's call log.
type orderRuntime struct {
	*fakeRuntime
	calls *[]string
}

func (r orderRuntime) Start(ctx context.Context, s TaskSpec) (Task, error) {
	*r.calls = append(*r.calls, "start")
	t, err := r.fakeRuntime.Start(ctx, s)
	return orderTask{t, r.calls}, err
}
func (r orderRuntime) Delete(ctx context.Context, id string) error {
	*r.calls = append(*r.calls, "delete")
	return r.fakeRuntime.Delete(ctx, id)
}

type orderTask struct {
	Task
	calls *[]string
}

func (t orderTask) Kill(ctx context.Context) error {
	*t.calls = append(*t.calls, "kill")
	return t.Task.Kill(ctx)
}

type fakeSysctls struct{}

func (fakeSysctls) Read() (string, string, int, error) { return "global", "global", 1, nil }

var inferenceStep = func() Step {
	s := step
	s.Profile, s.InferenceEndpoint = ProfileKataInference, "local-llm"
	return s
}()

func newInferenceTest(t *testing.T, bindErr error) (*Launcher, *fakeRuntime, *fakeChannel, *[]string) {
	t.Helper()
	l, rt, _ := newTest(t, "qemu", func(e isolatedverify.Expect) (isolatedverify.Result, error) {
		if !e.InferenceProfile || e.InferencePort != 1025 || e.ChannelMode != "SINGLE_ENDPOINT" || e.HostSysctls == nil {
			return isolatedverify.Result{}, errors.New("unexpected expectation")
		}
		return isolatedverify.Result{Shim: shimRef, VMMProc: vmmRef, Virtiofsd: vfsRef, VMM: "qemu", GuestCID: 42}, nil
	})
	calls := &[]string{}
	ch := &fakeChannel{calls: calls}
	l.cfg.Runtime = orderRuntime{rt, calls}
	l.cfg.Sysctls = fakeSysctls{}
	l.cfg.BindInference = func(_ context.Context, b InferenceBind) (InferenceChannel, error) {
		*calls = append(*calls, "bind")
		want := InferenceBind{MemberJobID: "job-1", Generation: "g-1", Attempt: 1, Endpoint: "local-llm",
			NetNSPath: "/run/nexus/netns/isolated/g-1", Port: 1025}
		if b != want {
			t.Errorf("bind %+v", b)
		}
		if bindErr != nil {
			return nil, bindErr
		}
		return ch, nil
	}
	return l, rt, ch, calls
}

func channelEnv(env []string) []string {
	return slices.DeleteFunc(slices.Clone(env), func(v string) bool { return strings.HasPrefix(v, tokenEnv+"=") })
}

func TestOfflineHasNoChannel(t *testing.T) {
	l, rt, _ := newTest(t, "qemu", passVerify)
	l.cfg.BindInference = func(context.Context, InferenceBind) (InferenceChannel, error) {
		t.Fatal("offline sandbox bound a listener")
		return nil, nil
	}
	sb, err := l.Launch(context.Background(), "job-1", "g-1", step, "tok")
	if err != nil {
		t.Fatal(err)
	}
	if env := channelEnv(rt.specs[0].Env); len(env) != 0 {
		t.Fatalf("env %v", env)
	}
	ev, _, err := sb.Verify(context.Background())
	if err != nil || !strings.Contains(ev, channelNone) || strings.Contains(ev, "enforced_inference_endpoint") {
		t.Fatalf("%s %v", ev, err)
	}
}

func TestInferenceChannelLifecycle(t *testing.T) {
	l, rt, ch, calls := newInferenceTest(t, nil)
	ctx := context.Background()
	sb, err := l.Launch(ctx, "job-1", "g-1", inferenceStep, "tok")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"NEXUS_VSOCK_HOST_CID=2", "NEXUS_VSOCK_INFERENCE_PORT=1025"}
	if env := channelEnv(rt.specs[0].Env); !slices.Equal(env, want) {
		t.Fatalf("env %v", env)
	}
	if ch.cid != 0 {
		t.Fatal("live target bound before verification")
	}
	ev, _, err := sb.Verify(ctx)
	if err != nil || ch.cid != 42 || !ch.alive() {
		t.Fatalf("verify %v cid %d", err, ch.cid)
	}
	if !strings.Contains(ev, `"channel_mode":"`+channelOne+`"`) || !strings.Contains(ev, `"enforced_inference_endpoint":"local-llm"`) {
		t.Fatalf("evidence %s", ev)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := sb.Kill(canceled); err != nil {
		t.Fatal(err)
	}
	if want := []string{"bind", "start", "revoke", "kill"}; !slices.Equal(*calls, want) {
		t.Fatalf("calls %v", *calls)
	}
}

func TestInferenceRevokedOnExitAndTeardown(t *testing.T) {
	l, _, _, calls := newInferenceTest(t, nil)
	ctx := context.Background()
	sb, err := l.Launch(ctx, "job-1", "g-1", inferenceStep, "tok")
	if err != nil {
		t.Fatal(err)
	}
	if err := sb.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	if want := []string{"bind", "start", "revoke"}; !slices.Equal(*calls, want) {
		t.Fatalf("calls %v", *calls)
	}
	*calls = nil
	if ok, err := (Ops{L: l, Verifier: &fakeVerifier{ok: true}}).Teardown(ctx, "job-1", "g-1"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if want := []string{"revoke", "delete"}; !slices.Equal(*calls, want) {
		t.Fatalf("calls %v", *calls)
	}
}

func TestOpenChannelCountsAsListener(t *testing.T) {
	l, _, ch, _ := newInferenceTest(t, nil)
	ctx := context.Background()
	if _, err := l.Launch(ctx, "job-1", "g-1", inferenceStep, "tok"); err != nil {
		t.Fatal(err)
	}
	if ok, err := (Ops{L: l, Verifier: &fakeVerifier{ok: false}}).Teardown(ctx, "job-1", "g-1"); ok || err == nil {
		t.Fatal("want unverified teardown to keep the sandbox")
	}
	o := Listeners{L: l}
	if n, err := o.OpenListeners(ctx, "g-1"); n != 0 || err != nil {
		t.Fatal(n, err)
	}
	ch.conns = 2
	if n, _ := o.OpenListeners(ctx, "g-1"); n != 2 {
		t.Fatal("open streams not counted", n)
	}
	ch.conns, ch.revoked = 0, false
	if n, _ := o.OpenListeners(ctx, "g-1"); n != 1 {
		t.Fatal("unrevoked channel not counted", n)
	}
}

func TestInferenceBindFailureAbortsBeforeStart(t *testing.T) {
	boom := errors.New("address in use")
	l, rt, _, calls := newInferenceTest(t, boom)
	if _, err := l.Launch(context.Background(), "job-1", "g-1", inferenceStep, "tok"); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if len(rt.specs) != 0 || !slices.Equal(*calls, []string{"bind"}) {
		t.Fatalf("started a sandbox: %v", *calls)
	}
}

func TestInferenceRefusals(t *testing.T) {
	l, rt, _ := newTest(t, "qemu", passVerify)
	offline := step
	offline.InferenceEndpoint = "local-llm"
	for _, s := range []Step{inferenceStep, offline} { // no backend; endpoint on offline
		if _, err := l.Launch(context.Background(), "job-1", "g-1", s, "tok"); !errors.Is(err, ErrChannelRefused) {
			t.Fatal(err)
		}
	}
	if len(rt.specs) != 0 {
		t.Fatal("started a sandbox")
	}
	cfg := l.cfg
	cfg.InferencePort = 1024
	if _, err := New(cfg); !errors.Is(err, ErrChannelRefused) {
		t.Fatal("Kata control port accepted", err)
	}
}
