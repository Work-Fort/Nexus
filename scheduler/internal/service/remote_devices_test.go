// SPDX-License-Identifier: Apache-2.0
package service_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/steprun"
)

type fakeJobDevices struct {
	mu        sync.Mutex
	attachErr error
	attached  []rootdomain.RemoteDeviceAttachRequest
	held      map[string]bool
	released  []string
}

func (f *fakeJobDevices) Attach(_ context.Context, req rootdomain.RemoteDeviceAttachRequest) (map[string]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.attached = append(f.attached, req)
	if f.attachErr != nil {
		return nil, f.attachErr
	}
	if f.held == nil {
		f.held = map[string]bool{}
	}
	f.held[req.JobID] = true
	return map[string]string{"NEXUS_DEVICE_ADB": "127.0.0.1:41000"}, nil
}

func (f *fakeJobDevices) ReleaseJob(_ context.Context, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.released = append(f.released, id)
	delete(f.held, id)
}

func (f *fakeJobDevices) ReleaseVM(context.Context, string) {}

func (f *fakeJobDevices) EnvForJob(id string) map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.held[id] {
		return nil
	}
	return map[string]string{"NEXUS_DEVICE_ADB": "127.0.0.1:41000"}
}

func (f *fakeJobDevices) EnvForVM(string) map[string]string { return nil }

func (f *fakeJobDevices) snapshot() ([]rootdomain.RemoteDeviceAttachRequest, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]rootdomain.RemoteDeviceAttachRequest(nil), f.attached...), append([]string(nil), f.released...)
}

// envStepRunner records the env of every step it starts, then runs it for real.
type envStepRunner struct {
	steprun.Runner
	mu   sync.Mutex
	envs []map[string]string
}

func (r *envStepRunner) Start(ctx context.Context, c domain.StepCommand) (domain.StepProcess, error) {
	r.mu.Lock()
	r.envs = append(r.envs, c.Env)
	r.mu.Unlock()
	return r.Runner.Start(ctx, c)
}

func (r *envStepRunner) seen() []map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]map[string]string(nil), r.envs...)
}

func withRemoteDevices(doc string) string {
	return strings.TrimSuffix(doc, "}") + `,"principal":"agent-9","remote_devices":[{"kind":"adb","owner":"alice"}]}`
}

func TestSubmitLeasesRemoteDevicesAndReleasesOnCancel(t *testing.T) {
	e := newEnv(t)
	rd := &fakeJobDevices{}
	e.rdev = rd
	e.build()

	// No id: the job gets one before its devices are leased to it.
	job := e.submit(withRemoteDevices(strings.Replace(e.doc("", base, 0, "fake"), `"id":"",`, "", 1)))
	if job.ID == "" || job.Spec.Principal != "agent-9" || len(job.Spec.RemoteDevices) != 1 {
		t.Fatalf("job = %+v", job.Spec)
	}
	attached, _ := rd.snapshot()
	if len(attached) != 1 || attached[0].JobID != job.ID || attached[0].Principal != "agent-9" || attached[0].Selectors[0].Owner != "alice" ||
		attached[0].BindIP != "" || attached[0].ClientIP != "" {
		t.Fatalf("attach = %+v", attached)
	}
	if _, err := e.svc.Cancel(context.Background(), job.ID); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if _, released := rd.snapshot(); !slices.Contains(released, job.ID) {
		t.Fatalf("cancel did not release: %v", released)
	}
}

func TestSubmitRemoteDeviceFailureRefusesTheJob(t *testing.T) {
	e := newEnv(t)
	rd := &fakeJobDevices{attachErr: rootdomain.ErrRemoteDeviceLeased}
	e.rdev = rd
	e.build()
	_, err := e.svc.Submit(context.Background(), []byte(withRemoteDevices(e.doc("rd-taken", base, 0, "fake"))))
	if !errors.Is(err, rootdomain.ErrRemoteDeviceLeased) {
		t.Fatalf("err = %v", err)
	}
	if _, err := e.store.GetJob(context.Background(), "rd-taken"); err == nil {
		t.Fatal("refused job was stored")
	}
}

func TestSubmitRemoteDevicesWithoutBridgeIsInvalid(t *testing.T) {
	e := newEnv(t)
	_, err := e.svc.Submit(context.Background(), []byte(withRemoteDevices(e.doc("rd-none", base, 0, "fake"))))
	if p, ok := asProblems(err); !ok || !strings.Contains(strings.Join(p, ";"), "remote_devices") {
		t.Fatalf("err = %v", err)
	}
}

func asProblems(err error) ([]string, bool) {
	var ve *domain.ValidationError
	if errors.As(err, &ve) {
		return ve.Problems, true
	}
	return nil, false
}

func TestStepsGetRemoteDeviceEnvAndJobEndReleases(t *testing.T) {
	e := newEnv(t)
	rd := &fakeJobDevices{}
	steps := &envStepRunner{}
	e.rdev, e.steps = rd, steps
	e.build()
	job := e.submit(withRemoteDevices(e.doc("rd-run", base, 0, "fake")))
	e.runAll()

	envs := steps.seen()
	if len(envs) == 0 || envs[0]["NEXUS_DEVICE_ADB"] != "127.0.0.1:41000" {
		t.Fatalf("step envs = %v", envs)
	}
	if j := e.job(job.ID); !j.State.Terminal() {
		t.Fatalf("job state = %v", j.State)
	}
	if _, released := rd.snapshot(); !slices.Contains(released, job.ID) {
		t.Fatalf("job end did not release: %v", released)
	}
}

// A caller authenticated with a client certificate who names no principal is
// the principal itself, so the authorizer never checks this daemon's identity.
func TestSubmitRemoteDevicesDefaultsPrincipalToCaller(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    *auth.Principal
		want string
	}{
		{"mtls", &auth.Principal{Subject: "agent-mtls", AuthMethod: "mtls"}, "agent-mtls"},
		{"loopback", &auth.Principal{Subject: "loopback", AuthMethod: "loopback"}, ""},
		{"no auth", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			rd := &fakeJobDevices{}
			e.rdev = rd
			e.build()
			ctx := context.Background()
			if tc.p != nil {
				ctx = auth.WithPrincipal(ctx, *tc.p)
			}
			doc := strings.TrimSuffix(e.doc("rd-caller", base, 0, "fake"), "}") + `,"remote_devices":[{"kind":"adb","owner":"alice"}]}`
			job, err := e.svc.Submit(ctx, []byte(doc))
			if err != nil {
				t.Fatalf("submit: %v", err)
			}
			attached, _ := rd.snapshot()
			if len(attached) != 1 || attached[0].Principal != tc.want || job.Spec.Principal != tc.want {
				t.Fatalf("attach = %+v, job principal %q, want %q", attached, job.Spec.Principal, tc.want)
			}
		})
	}
}

func TestSubmitRemoteDevicesKeepsExplicitPrincipal(t *testing.T) {
	e := newEnv(t)
	rd := &fakeJobDevices{}
	e.rdev = rd
	e.build()
	ctx := auth.WithPrincipal(context.Background(), auth.Principal{Subject: "agent-mtls", AuthMethod: "mtls"})
	if _, err := e.svc.Submit(ctx, []byte(withRemoteDevices(e.doc("rd-explicit", base, 0, "fake")))); err != nil {
		t.Fatalf("submit: %v", err)
	}
	if attached, _ := rd.snapshot(); len(attached) != 1 || attached[0].Principal != "agent-9" {
		t.Fatalf("attach = %+v", attached)
	}
}

// Naming another identity as a job's principal needs device:delegate or node:admin;
// build:submit alone may name only nobody or itself, and personal device:use
// rights never let a caller act for a different (even Hive-granted) worker.
func TestSubmitPrincipalNeedsDeviceUse(t *testing.T) {
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["agent-a"], "capabilities": ["build:submit"]},
		{"principals": ["service-flow"], "capabilities": ["build:submit", "device:use", "device:delegate"]},
		{"principals": ["personal"], "capabilities": ["build:submit", "device:use"]},
		{"principals": ["admin"], "capabilities": ["node:admin"]},
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, caller, principal string
		devices, allowed        bool
	}{
		{"submit other with devices", "agent-a", "agent-9", true, false},
		{"submit other without devices", "agent-a", "agent-9", false, false},
		{"submit self", "agent-a", "agent-a", true, true},
		{"submit empty", "agent-a", "", true, true},
		{"device:delegate other", "service-flow", "agent-9", true, true},
		{"personal device:use other refused", "personal", "agent-9", true, false},
		{"personal device:use self", "personal", "personal", true, true},
		{"node:admin other", "admin", "agent-9", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			rd := &fakeJobDevices{}
			e.rdev = rd
			e.policy = func() *auth.PolicyEngine { return pe }
			e.build()
			ctx := auth.WithPrincipal(context.Background(), auth.Principal{Subject: tc.caller, AuthMethod: "apikey"})
			doc := strings.TrimSuffix(e.doc("rd-act", base, 0, "fake"), "}")
			if tc.principal != "" {
				doc += `,"principal":"` + tc.principal + `"`
			}
			if tc.devices {
				doc += `,"remote_devices":[{"kind":"adb","owner":"alice"}]`
			}
			_, err := e.svc.Submit(ctx, []byte(doc+"}"))
			var forbidden *domain.ForbiddenError
			if tc.allowed {
				if err != nil {
					t.Fatalf("submit: %v", err)
				}
				return
			}
			if !errors.As(err, &forbidden) {
				t.Fatalf("err = %v, want ForbiddenError", err)
			}
			if attached, _ := rd.snapshot(); len(attached) != 0 {
				t.Fatalf("leased despite refusal: %+v", attached)
			}
			if _, err := e.store.GetJob(context.Background(), "rd-act"); err == nil {
				t.Fatal("refused job was stored")
			}
		})
	}
}

type fakeAttemptPrep struct {
	mu        sync.Mutex
	err       error
	netns     string   // the namespace a bridged attempt joins ("" none)
	expired   bool     // the prepared reservation is gone at activation
	gone      bool     // the expired reservation was dropped (netns now "")
	prepared  []string // job/attempt
	activated []string
	ended     []string // job/attempt:reason
}

func (f *fakeAttemptPrep) PrepareJobAttempt(_ context.Context, jobID, attemptID, _ string) (func() bool, func(string), error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, nil, f.err
	}
	key := jobID + "/" + attemptID
	f.prepared = append(f.prepared, key)
	return func() bool {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.activated = append(f.activated, key)
			if f.expired {
				// Like the real bridge host, an expired reservation is
				// dropped: the attempt no longer reports a namespace.
				f.gone = true
			}
			return !f.expired
		}, func(reason string) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.ended = append(f.ended, key+":"+reason)
		}, nil
}

func (f *fakeAttemptPrep) AttemptNetNS(string, string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.gone {
		return ""
	}
	return f.netns
}

func (f *fakeAttemptPrep) snapshot() (p, a, e []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.prepared), slices.Clone(f.activated), slices.Clone(f.ended)
}

// Each submission with remote_devices gets its own attempt id; with an
// attempt preparer the attempt is prepared before the attach, activated
// when the job runs and ended once it is terminal.
func TestSubmitPreparesActivatesAndEndsTheJobAttempt(t *testing.T) {
	e := newEnv(t)
	rd := &fakeJobDevices{}
	prep := &fakeAttemptPrep{netns: "/run/netns/job-attempt-x"} // bridged to another node
	e.rdev, e.attemptPrep = rd, prep
	e.build()
	job := e.submit(withRemoteDevices(e.doc("rd-att", base, 0, "fake")))
	attached, _ := rd.snapshot()
	if len(attached) != 1 || !strings.HasPrefix(attached[0].AttemptID, "att_") {
		t.Fatalf("attach = %+v, want a fresh attempt id", attached)
	}
	p, _, _ := prep.snapshot()
	if len(p) != 1 || p[0] != job.ID+"/"+attached[0].AttemptID {
		t.Fatalf("prepared = %v", p)
	}
	e.runAll()
	_, a, ended := prep.snapshot()
	if len(a) != 1 || len(ended) != 1 || !strings.HasPrefix(ended[0], p[0]+":") {
		t.Fatalf("activated = %v ended = %v", a, ended)
	}
}

// A failed attach ends the prepared attempt; a failed preparation (no
// per-attempt network isolation) refuses the job before any attach.
func TestSubmitAttemptPreparationFailuresFailClosed(t *testing.T) {
	e := newEnv(t)
	rd := &fakeJobDevices{attachErr: rootdomain.ErrRemoteDeviceLeased}
	prep := &fakeAttemptPrep{}
	e.rdev, e.attemptPrep = rd, prep
	e.build()
	if _, err := e.svc.Submit(context.Background(), []byte(withRemoteDevices(e.doc("rd-att-fail", base, 0, "fake")))); !errors.Is(err, rootdomain.ErrRemoteDeviceLeased) {
		t.Fatalf("err = %v", err)
	}
	if p, _, ended := prep.snapshot(); len(p) != 1 || len(ended) != 1 {
		t.Fatalf("prepared = %v ended = %v", p, ended)
	}

	e2 := newEnv(t)
	rd2 := &fakeJobDevices{}
	e2.rdev, e2.attemptPrep = rd2, &fakeAttemptPrep{err: errors.New("no per-attempt network")}
	e2.build()
	if _, err := e2.svc.Submit(context.Background(), []byte(withRemoteDevices(e2.doc("rd-att-iso", base, 0, "fake")))); err == nil {
		t.Fatal("job without per-attempt isolation accepted")
	}
	if attached, _ := rd2.snapshot(); len(attached) != 0 {
		t.Fatalf("attached without isolation: %v", attached)
	}
}

// A job attempt bridged to devices other nodes own runs its steps only in
// the attempt's own network namespace: a step runner that cannot put it
// there (host steps) fails the step closed before anything starts, and the
// attempt is ended.
func TestAttemptStepsWithoutContainerRunnerFailClosed(t *testing.T) {
	e := newEnv(t)
	rd := &fakeJobDevices{}
	prep := &fakeAttemptPrep{netns: "/run/netns/job-attempt-x"}
	e.rdev, e.attemptPrep = rd, prep
	e.build()
	job := e.submit(withRemoteDevices(e.doc("rd-ns", base, 0, "fake")))
	e.runAll()
	j := e.job(job.ID)
	if j.State != domain.JobFailed {
		t.Fatalf("state = %v, want failed", j.State)
	}
	last := j.Run.Steps[len(j.Run.Steps)-1]
	eq(t, "outcome", last.Outcome, domain.OutcomeSpawnFailed)
	if !strings.Contains(j.Run.ErrorDetail, "isolated network namespace") {
		t.Fatalf("error detail %q", j.Run.ErrorDetail)
	}
	if _, _, ended := prep.snapshot(); len(ended) != 1 {
		t.Fatalf("ended = %v", ended)
	}
}

// A job whose devices all resolved on this machine (no bridge to another
// node) does not hold the attempt's network namespace for its lifetime: the
// attempt is ended right after the attach, and the job runs normally.
func TestSubmitLocalOnlyDevicesReleaseTheAttemptRightAway(t *testing.T) {
	e := newEnv(t)
	rd := &fakeJobDevices{}
	prep := &fakeAttemptPrep{}
	e.rdev, e.attemptPrep = rd, prep
	e.build()
	job := e.submit(withRemoteDevices(e.doc("rd-local", base, 0, "fake")))
	p, a, ended := prep.snapshot()
	if len(p) != 1 || len(a) != 0 || len(ended) != 1 || ended[0] != p[0]+":local devices only" {
		t.Fatalf("prepared = %v activated = %v ended = %v", p, a, ended)
	}
	e.runAll()
	if j := e.job(job.ID); j.State != domain.JobDone {
		t.Fatalf("state = %v (%s)", j.State, j.Run.ErrorDetail)
	}
	if _, _, ended := prep.snapshot(); len(ended) != 1 {
		t.Fatalf("ended twice: %v", ended)
	}
}

// A job attempt bridged to another node whose prepared reservation expired
// before the job started running fails before any step starts
// (spawn_failed) and the attempt (bridges, namespace) is ended.
func TestAttemptExpiredBeforeRunningFailsBeforeAnyStep(t *testing.T) {
	e := newEnv(t)
	rd := &fakeJobDevices{}
	prep := &fakeAttemptPrep{netns: "/run/netns/job-attempt-x", expired: true}
	e.rdev, e.attemptPrep = rd, prep
	e.build()
	job := e.submit(withRemoteDevices(e.doc("rd-exp", base, 0, "fake")))
	e.runAll()
	j := e.job(job.ID)
	if j.State != domain.JobFailed {
		t.Fatalf("state = %v, want failed", j.State)
	}
	if len(j.Run.Steps) == 0 {
		t.Fatal("no step record")
	}
	last := j.Run.Steps[len(j.Run.Steps)-1]
	eq(t, "outcome", last.Outcome, domain.OutcomeSpawnFailed)
	if !strings.Contains(j.Run.ErrorDetail, "expired") {
		t.Fatalf("error detail %q", j.Run.ErrorDetail)
	}
	if ns := prep.AttemptNetNS(job.ID, ""); ns != "" {
		t.Fatalf("stub still reports namespace %q after expiry", ns)
	}
	if _, _, ended := prep.snapshot(); len(ended) != 1 {
		t.Fatalf("ended = %v", ended)
	}
	rd.mu.Lock()
	released := slices.Clone(rd.released)
	rd.mu.Unlock()
	if len(released) == 0 {
		t.Fatal("job leases not released")
	}
}
