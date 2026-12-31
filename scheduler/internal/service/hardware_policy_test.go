// SPDX-License-Identifier: Apache-2.0
package service_test

import (
	"context"
	"errors"
	"strconv"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func hardwarePolicy(t *testing.T) *auth.PolicyEngine {
	t.Helper()
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["granted"], "capabilities": ["build:submit", "device:delegate"], "limits": {"job_device_classes": ["gpu"]}},
		{"principals": ["plain"], "capabilities": ["build:submit", "device:delegate"], "limits": {"vm_device_classes": ["gpu"]}},
		{"principals": ["group:gpu-people"], "capabilities": ["build:submit", "device:delegate"], "limits": {"job_device_classes": ["gpu"]}}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	return pe
}

func TestSubmitHardwarePolicy(t *testing.T) {
	as := func(who, method string) context.Context {
		return auth.WithPrincipal(context.Background(), auth.Principal{Subject: who, AuthMethod: method})
	}
	be := newBuildEnv(t, 4)
	e := be.env
	e.inv = fakeInventory{inv: rootdomain.HostInventory{
		Devices: map[rootdomain.DeviceClass][]rootdomain.HostDevice{rootdomain.DeviceClassGPU: {{Path: "/dev/kfd"}}},
	}}
	pe := hardwarePolicy(t)
	e.policy = func() *auth.PolicyEngine { return pe }
	e.build()

	const direct = `"device_classes":["gpu"]`
	n := 0
	next := func() int { n++; return n }
	doc := func(extra string) string {
		d := e.doc("hw"+strconv.Itoa(next()), `"baseline"`, 0, "fake")
		if extra == "" {
			return d
		}
		return d[:len(d)-1] + "," + extra + "}"
	}
	forbidden := func(name string, ctx context.Context, doc string) {
		t.Helper()
		_, err := e.svc.Submit(ctx, []byte(doc))
		var f *domain.ForbiddenError
		if !errors.As(err, &f) {
			t.Errorf("%s: %v, want 403", name, err)
		}
	}
	allowed := func(name string, ctx context.Context, doc string) {
		t.Helper()
		if _, err := e.svc.Submit(ctx, []byte(doc)); err != nil {
			t.Errorf("%s: %v, want allowed", name, err)
		}
	}

	forbidden("direct", as("plain", "apikey"), doc(direct))
	forbidden("no rule", as("stranger", "apikey"), doc(direct))
	allowed("direct granted", as("granted", "apikey"), doc(direct))
	allowed("no hardware", as("plain", "apikey"), doc(""))
	allowed("loopback", as("loopback", "loopback"), doc(direct))

	// delegated: both the caller and the named principal need the class
	forbidden("delegate to plain", as("granted", "apikey"), doc(direct+`,"principal":"plain"`))
	forbidden("delegate by plain", as("plain", "apikey"), doc(direct+`,"principal":"granted"`))
	allowed("delegate granted", as("granted", "apikey"), doc(direct+`,"principal":"granted"`))

	// An OIDC person naming itself by its "oidc:<subject>" identity is checked as
	// itself, with its groups, not as a bare name no rule matches.
	person := auth.WithPrincipal(context.Background(), auth.Principal{Subject: "abc", AuthMethod: "oidc", Groups: []string{"gpu-people"}})
	allowed("oidc self by identity", person, doc(direct+`,"principal":"oidc:abc"`))
	allowed("oidc self by subject", person, doc(direct+`,"principal":"abc"`))
	forbidden("oidc delegate to plain", person, doc(direct+`,"principal":"plain"`))

	be.prof.Devices = []rootdomain.DeviceClass{rootdomain.DeviceClassGPU}
	forbidden("profile", as("plain", "apikey"), be.buildDoc("hw"+strconv.Itoa(next()), "main"))
	allowed("profile granted", as("granted", "apikey"), be.buildDoc("hw"+strconv.Itoa(next()), "main"))

	e.policy = func() *auth.PolicyEngine { return nil }
	e.build()
	allowed("open mode", as("plain", "apikey"), doc(direct))
}

func TestSubmitHardwarePolicyEngineDevices(t *testing.T) {
	ee := engineEnv(t)
	pe := hardwarePolicy(t)
	ee.policy = func() *auth.PolicyEngine { return pe }
	ee.build()
	ctx := func(who string) context.Context {
		return auth.WithPrincipal(context.Background(), auth.Principal{Subject: who, AuthMethod: "apikey"})
	}
	id := 0
	for device, hardware := range map[string]string{"/dev/kfd": "gpu", "nvidia.com/gpu=all": "gpu", "/dev/accel/accel0": "npu", "/dev/fuse": "device"} {
		ee.cfg.Policy.Engines[domain.EngineLlamaServer].Devices = []string{device}
		id++
		doc := func(suffix string) []byte { return []byte(ee.doc("eng"+strconv.Itoa(id)+suffix, eng1, 0, "fake")) }
		_, err := ee.svc.Submit(ctx("plain"), doc("a"))
		var f *domain.ForbiddenError
		if !errors.As(err, &f) {
			t.Errorf("%s: %v, want 403", device, err)
		}
		if hardware != "gpu" {
			if _, err := ee.svc.Submit(ctx("granted"), doc("b")); !errors.As(err, &f) {
				t.Errorf("%s: %v, want 403 for a %s device", device, err, hardware)
			}
		} else if _, err := ee.svc.Submit(ctx("granted"), doc("b")); err != nil {
			t.Errorf("%s: %v, want allowed", device, err)
		}
	}
}

// submitGPUJob submits a GPU job as who under policy and returns the error.
func submitGPUJob(t *testing.T, policy, who string) error {
	t.Helper()
	pe, err := auth.ParsePolicy([]byte(policy))
	if err != nil {
		t.Fatal(err)
	}
	e := newBuildEnv(t, 4).env
	e.inv = fakeInventory{inv: rootdomain.HostInventory{
		Devices: map[rootdomain.DeviceClass][]rootdomain.HostDevice{rootdomain.DeviceClassGPU: {{Path: "/dev/kfd"}}},
	}}
	e.policy = func() *auth.PolicyEngine { return pe }
	e.build()
	d := e.doc("hw", `"baseline"`, 0, "fake")
	ctx := auth.WithPrincipal(context.Background(), auth.Principal{Subject: who, AuthMethod: "apikey"})
	_, err = e.svc.Submit(ctx, []byte(d[:len(d)-1]+`,"device_classes":["gpu"]}`))
	return err
}

// Neither a "*" admin beside a restricted worker, nor anyone on a Fort whose
// policy sets no hardware limit, meets a hidden hardware refusal on jobs.
func TestWildcardAdminAllowedHardwareWithoutHiddenLimits(t *testing.T) {
	if err := submitGPUJob(t, `{"nexus": [
		{"principals": ["admin"], "capabilities": ["*"]},
		{"principals": ["worker"], "capabilities": ["build:submit"], "limits": {"job_device_classes": ["gpu"]}}]}`, "admin"); err != nil {
		t.Errorf("wildcard admin: %v, want allowed", err)
	}
	if err := submitGPUJob(t, `{"nexus": [
		{"principals": ["dev"], "capabilities": ["vm:launch", "device:attach", "build:submit"]}]}`, "dev"); err != nil {
		t.Errorf("policy without hardware limits: %v, want allowed", err)
	}
}

// A jobs-only rule grants GPU jobs to its principals and to nobody else. Its VM
// half is in internal/app.
func TestExplicitJobsOnlyPolicyBlocksVMHardwareAndAllowsGPUJob(t *testing.T) {
	const policy = `{"nexus": [
		{"principals": ["dev"], "capabilities": ["vm:launch", "device:attach", "build:submit"], "limits": {"job_device_classes": ["gpu"]}},
		{"principals": ["other"], "capabilities": ["vm:launch", "device:attach", "build:submit"]}]}`
	if err := submitGPUJob(t, policy, "dev"); err != nil {
		t.Errorf("dev: %v, want allowed", err)
	}
	var f *domain.ForbiddenError
	if err := submitGPUJob(t, policy, "other"); !errors.As(err, &f) {
		t.Errorf("other: %v, want 403", err)
	}
}
